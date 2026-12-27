<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

use phpseclib\Net\SCP;

class Unit_Net_SCPUnitTest extends PhpseclibTestCase
{
    private function createSCP()
    {
        $scp = new SCP(null);
        $scp->ssh = new SCPUnitTest_RecordedExec();
        $scp->mode = SCP::MODE_SSH2;
        return $scp;
    }

    public function testRemotePathsAreQuotedForAPOSIXShell()
    {
        // escapeshellarg() uses double quotes on Windows, in which a POSIX shell still expands $(...) and `...`
        $tests = array(
            'x$(id)' => "'x\$(id)'",
            'x`id`' => "'x`id`'",
            "it's" => "'it'\\''s'",
            'a b' => "'a b'",
            '%PATH%!"' => "'%PATH%!\"'",
            // without the .txt it would end inside a UTF-8 character, which breaks later basename() calls on PHP 5.3
            "caf\xE9.txt" => "'caf\xE9.txt'"
        );
        foreach ($tests as $name => $quoted) {
            $scp = $this->createSCP();
            $this->assertFalse($scp->put($name, 'data'));
            $this->assertFalse($scp->get($name));
            $this->assertSame(array("scp -t $quoted", "scp -f $quoted"), $scp->ssh->commands, $name);
        }
    }

    public function testNewlinesAreRefused()
    {
        // the file name goes into the "C" record, which a newline ends
        $scp = $this->createSCP();
        $this->assertFalse(@$scp->put("a\nC0644 4 b", 'data'));
        $this->assertSame(array(), $scp->ssh->commands);
    }
}

class SCPUnitTest_RecordedExec
{
    var $commands = array();

    function exec($command, $callback = null)
    {
        $this->commands[] = $command;
        return false;
    }
}
