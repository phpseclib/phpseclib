<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Net;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Exception\InvalidArgumentException;
use phpseclib4\Net\SCP;
use phpseclib4\Tests\PhpseclibTestCase;

use function fwrite;
use function rewind;
use function tmpfile;

final class SCPUnitTest extends PhpseclibTestCase
{
    /**
     * Returns an SCP object that adds the commands it would run to $commands instead of running them
     *
     * @param list<string> $commands
     */
    private static function createSCP(array &$commands): SCP
    {
        return new class ('localhost', $commands) extends SCP {
            /** @var list<string> */
            private array $commands;

            /**
             * @param list<string> $commands
             */
            public function __construct(string $host, array &$commands)
            {
                parent::__construct($host);
                $this->commands = &$commands;
                $this->bitmap = self::MASK_CONNECTED | self::MASK_LOGIN;
            }

            protected function initExec(string $command): void
            {
                $this->commands[] = $command;
                throw new \LogicException('stopped before running the command');
            }
        };
    }

    public function testRemotePathsAreQuotedForAPOSIXShell(): void
    {
        // escapeshellarg() uses double quotes on Windows, in which a POSIX shell still expands $(...) and `...`
        $tests = [
            'x$(id)' => "'x\$(id)'",
            'x`id`' => "'x`id`'",
            "it's" => "'it'\\''s'",
            'a b' => "'a b'",
            '%PATH%!"' => "'%PATH%!\"'",
            "caf\xE9" => "'caf\xE9'",
        ];
        foreach ($tests as $name => $quoted) {
            $commands = [];
            $scp = self::createSCP($commands);
            foreach (['put', 'get'] as $method) {
                try {
                    $method === 'put' ? $scp->put($name, 'data') : $scp->get($name);
                    $this->fail("$method() should have stopped at initExec()");
                } catch (\LogicException) {
                }
            }
            $this->assertSame(["scp -t $quoted", "scp -f $quoted"], $commands, $name);
        }
    }

    public function testNewlinesAreRefused(): void
    {
        // the file name goes into the "C" record, which a newline ends
        $commands = [];
        $scp = self::createSCP($commands);
        try {
            $scp->put("a\nC0644 4 b", 'data');
            $this->fail('A file name with a newline should have been refused');
        } catch (InvalidArgumentException) {
        }
        $this->assertSame([], $commands);
    }

    /**
     * @return array<string, array{int}>
     */
    public static function sourceModes(): array
    {
        return [
            'SOURCE_STRING' => [SCP::SOURCE_STRING],
            'SOURCE_LOCAL_FILE' => [SCP::SOURCE_LOCAL_FILE],
        ];
    }

    #[DataProvider('sourceModes')]
    public function testPutReadsStreamsAndLeavesThemOpen(int $mode): void
    {
        $sent = '';
        $scp = new class ($sent) extends SCP {
            private string $sent;

            public function __construct(string &$sent)
            {
                parent::__construct('localhost');
                $this->sent = &$sent;
                $this->bitmap = self::MASK_CONNECTED | self::MASK_LOGIN;
                $this->packet_size_client_to_server[self::CHANNEL_EXEC] = 7;
            }

            protected function initExec(string $command): void
            {
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                return "\0";
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
                $this->sent .= $data;
            }

            protected function close_channel(int $client_channel): void
            {
            }
        };

        $fp = tmpfile();
        fwrite($fp, 'zzzzzzzzzz');
        rewind($fp);
        $scp->put('file.txt', $fp, $mode);

        $this->assertSame("C0644 10 file.txt\nzzzzzzzzzz", $sent);
        $this->assertIsResource($fp);
    }
}
