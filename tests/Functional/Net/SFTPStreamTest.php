<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2015 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Functional\Net;

use phpseclib3\Net\SFTP\Stream;

class SFTPStreamTest extends SFTPTestCase
{
    public static function setUpBeforeClass()
    {
        Stream::register();
        parent::setUpBeforeClass();
    }

    public static function tearDownAfterClass()
    {
        stream_wrapper_unregister('sftp');
        parent::tearDownAfterClass();
    }

    public function testFopenFcloseCreatesFile()
    {
        $context = stream_context_create([
            'sftp' => ['session' => $this->sftp],
        ]);
        $fp = fopen($this->buildUrl('fooo.txt'), 'wb', false, $context);
        $this->assertIsResource($fp);
        fclose($fp);
        $this->assertSame(0, $this->sftp->filesize('fooo.txt'));
    }

    /**
     * @group github778
     */
    public function testFilenameWithHash()
    {
        $context = stream_context_create([
            'sftp' => ['session' => $this->sftp],
        ]);
        $fp = fopen($this->buildUrl('te#st.txt'), 'wb', false, $context);
        fputs($fp, 'zzzz');
        fclose($fp);

        $this->assertContains('te#st.txt', $this->sftp->nlist());
    }

    /**
     * Tests connection reuse functionality same as ssh2 extension:
     * {@link http://php.net/manual/en/wrappers.ssh2.php#refsect1-wrappers.ssh2-examples}
     */
    public function testConnectionReuse()
    {
        $originalConnectionsCount = count(\phpseclib3\Net\SSH2::getConnections());
        $session = $this->sftp;
        $dirs = scandir("sftp://$session/");
        $this->assertCount($originalConnectionsCount, \phpseclib3\Net\SSH2::getConnections());
        $this->assertEquals(['.', '..'], array_slice($dirs, 0, 2));
    }

    /**
     * @group github1552
     */
    public function testStreamSelect()
    {
        $context = stream_context_create([
            'sftp' => ['session' => $this->sftp],
        ]);
        $fp = fopen($this->buildUrl('fooo.txt'), 'wb', false, $context);
        $read = [$fp];
        $write = $except = null;
        stream_select($read, $write, $except, 0);
    }

    public function testReadZero()
    {
        $context = stream_context_create([
            'sftp' => ['session' => $this->sftp],
        ]);
        $this->sftp->put('zero.txt', '0');
        $this->assertSame('0', file_get_contents($this->buildUrl('zero.txt'), false, $context));

        $this->sftp->put('zero-tail.txt', str_repeat('a', 8192) . '0');
        $this->assertSame(str_repeat('a', 8192) . '0', file_get_contents($this->buildUrl('zero-tail.txt'), false, $context));
    }

    public function testPutEmptyStream()
    {
        $context = stream_context_create([
            'sftp' => ['session' => $this->sftp],
        ]);
        $this->sftp->put('empty.txt', '');
        $fp = fopen($this->buildUrl('empty.txt'), 'rb', false, $context);
        $this->assertIsResource($fp);
        $this->assertTrue($this->sftp->put('empty-copy.txt', $fp));
        fclose($fp);
        $this->assertSame(0, $this->sftp->filesize('empty-copy.txt'));
    }

    protected function buildUrl($suffix)
    {
        return sprintf(
            'sftp://via-context/%s/%s',
            $this->sftp->pwd(),
            $suffix
        );
    }
}
