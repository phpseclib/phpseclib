<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Net;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Exception\ConnectionClosedException;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Net\SFTP;
use phpseclib4\Net\SFTP\Attribute;
use phpseclib4\Net\SFTP\FileType;
use phpseclib4\Net\SFTP\PacketType;
use phpseclib4\Net\SFTP\StatusCode;
use phpseclib4\Net\SSH2;
use phpseclib4\Tests\PhpseclibTestCase;

class SFTPUnitTest extends PhpseclibTestCase
{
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

    public function testTruncatedRequestIdPacketIsRejectedWithoutBuffering(): void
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
        $sftp->disableStatCache();

        // a length of 4 leaves no room for the request id that follows the packet type
        $sftp->responses[] = pack('NC', 4, PacketType::ATTRS) . "\x01\x02\x03";
        try {
            $sftp->stat('file.txt');
            $this->fail('Expected a truncated packet to be rejected');
        } catch (UnexpectedValueException $e) {
            $this->assertSame('Packet is too small', $e->getMessage());
        }

        // nothing of the truncated packet is left to be read as part of the next one
        $sftp->responses[] = pack('NCNNJN', 21, PacketType::ATTRS, 1, Attribute::SIZE | Attribute::PERMISSIONS, 5, 0100644);
        $this->assertSame(5, $sftp->stat('file.txt')['size']);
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
}
