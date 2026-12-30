<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\Net;

use phpseclib3\Net\SCP;
use phpseclib3\Tests\PhpseclibTestCase;

class SCPUnitTest extends PhpseclibTestCase
{
    public function testRemotePathsAreQuotedForAPOSIXShell()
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
            $scp = new SCPRecordedExec('localhost');
            $this->assertFalse($scp->put($name, 'data'));
            $this->assertFalse($scp->get($name));
            $this->assertSame(["scp -t $quoted", "scp -f $quoted"], $scp->commands, $name);
        }
    }

    public function testNewlinesAreRefused()
    {
        // the file name goes into the "C" record, which a newline ends
        $scp = new SCPRecordedExec('localhost');
        $this->assertFalse($scp->put("a\nC0644 4 b", 'data'));
        $this->assertSame([], $scp->commands);
    }
}

class SCPRecordedExec extends SCP
{
    public $commands = [];

    public function __construct($host)
    {
        parent::__construct($host);
        $this->bitmap = self::MASK_CONNECTED | self::MASK_LOGIN;
    }

    public function exec($command, $callback = null)
    {
        $this->commands[] = $command;
        return false;
    }
}
