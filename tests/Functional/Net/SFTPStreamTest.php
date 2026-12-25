<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2015 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

use phpseclib\Net\SFTP\Stream;

class Functional_Net_SFTPStreamTest extends Functional_Net_SFTPTestCase
{
    public static function setUpBeforeClass()
    {
        Stream::register();
        parent::setUpBeforeClass();
    }

    public function testFopenFcloseCreatesFile()
    {
        $context = stream_context_create(array(
            'sftp' => array('session' => $this->sftp),
        ));
        $fp = fopen($this->buildUrl('fooo.txt'), 'wb', false, $context);
        $this->assertTrue(is_resource($fp));
        fclose($fp);
        $this->assertSame(0, $this->sftp->size('fooo.txt'));
    }

    /**
     * @group github778
     */
    public function testFilenameWithHash()
    {
        $context = stream_context_create(array(
            'sftp' => array('session' => $this->sftp),
        ));
        $fp = fopen($this->buildUrl('te#st.txt'), 'wb', false, $context);
        fputs($fp, 'zzzz');
        fclose($fp);

        $this->assertTrue(in_array('te#st.txt', $this->sftp->nlist()));
    }

    public function testReadZero()
    {
        $context = stream_context_create(array(
            'sftp' => array('session' => $this->sftp),
        ));
        $this->sftp->put('zero.txt', '0');
        $this->assertSame('0', file_get_contents($this->buildUrl('zero.txt'), false, $context));

        $this->sftp->put('zero-tail.txt', str_repeat('a', 8192) . '0');
        $this->assertSame(str_repeat('a', 8192) . '0', file_get_contents($this->buildUrl('zero-tail.txt'), false, $context));
    }

    public function testPutEmptyStream()
    {
        $context = stream_context_create(array(
            'sftp' => array('session' => $this->sftp),
        ));
        $this->sftp->put('empty.txt', '');
        $fp = fopen($this->buildUrl('empty.txt'), 'rb', false, $context);
        $this->assertTrue(is_resource($fp));
        $this->assertTrue($this->sftp->put('empty-copy.txt', $fp));
        fclose($fp);
        $this->assertSame(0, $this->sftp->size('empty-copy.txt'));
    }

    public function testSessionFromGlobalVariable()
    {
        self::requireInternals('phpseclib\Net\SFTP\Stream');

        $this->sftp->put('global.txt', 'zzzz');

        $GLOBALS['phpseclib_stream_test_sftp'] = $this->sftp;
        $url = sprintf('sftp://$phpseclib_stream_test_sftp/%s/global.txt', $this->sftp->pwd());
        $this->assertSame('zzzz', file_get_contents($url));
        unset($GLOBALS['phpseclib_stream_test_sftp']);
    }

    public function testGlobalVariableThatIsNotASession()
    {
        $GLOBALS['phpseclib_stream_test_sftp'] = 'not a session';
        $url = sprintf('sftp://$phpseclib_stream_test_sftp/%s/global.txt', $this->sftp->pwd());
        $this->assertFalse(@file_get_contents($url));
        unset($GLOBALS['phpseclib_stream_test_sftp']);
    }

    public function testMissingGlobalVariable()
    {
        $url = sprintf('sftp://$phpseclib_stream_test_missing/%s/global.txt', $this->sftp->pwd());
        $this->assertFalse(@file_get_contents($url));
        $this->assertFalse(array_key_exists('phpseclib_stream_test_missing', $GLOBALS));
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
