<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Net;

use phpseclib4\Exception\InvalidArgumentException;
use phpseclib4\Net\SCP;
use phpseclib4\Tests\PhpseclibTestCase;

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
}
