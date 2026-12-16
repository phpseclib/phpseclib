<?php
/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

use phpseclib\Crypt\AES;
use phpseclib\Crypt\Base;

class Unit_Crypt_AES_OpenSSLEmulatedCTRTest extends PhpseclibTestCase
{
    /**
     * @return array
     */
    public function emulatedCTRCombos()
    {
        $combos = array(
            array(1, 3),
            array(3, 6, 7),
            array(15, 4),
            array(3, 6, 10, 16),
            array(16, 16),
            array(3, 6, 7, 16),
            array(16, 3, 6, 7),
            array(8, 24),
            array(31, 31),
            array(17, 33, 50),
            array(2, 2, 2, 2, 2, 2, 2, 2, 2, 2),
            array(0, 3, 0, 5)
        );

        $result = array();
        foreach ($combos as $combo) {
            foreach (array('encrypt', 'decrypt') as $op) {
                $result[] = array($op, $combo);
            }
        }

        return $result;
    }

    /**
     * OpenSSL doesn't support CTR mode for every cipher phpseclib does so phpseclib emulates it with ECB for those
     * ciphers. Since AES-CTR is supported by OpenSSL the emulation is forced by making AES ask OpenSSL for a CTR
     * cipher that doesn't exist.
     *
     * @dataProvider emulatedCTRCombos
     */
    public function testContinuousBuffer($op, $test)
    {
        self::requireInternals('phpseclib\Crypt\Base');

        $key = str_repeat('a', 16);
        $iv = str_repeat('x', 16);

        $aes = new OpenSSLEmulatedCTRTest_AES(Base::MODE_CTR);
        $aes->setPreferredEngine(Base::ENGINE_OPENSSL);
        $aes->enableContinuousBuffer();
        $aes->setKey($key);
        $aes->setIV($iv);
        if ($aes->getEngine() != Base::ENGINE_OPENSSL || !in_array('aes-128-ctr', openssl_get_cipher_methods())) {
            self::markTestSkipped('Unable to initialize OpenSSL engine');
        }

        $input = '';
        for ($i = 0; $i < array_sum($test); $i++) {
            $input.= chr($i);
        }
        // CTR mode encryption and decryption are the same operation. prior to PHP 5.4.0 OPENSSL_RAW_DATA was not
        // defined and openssl_encrypt() expected a boolean $raw_output instead
        $options = defined('OPENSSL_RAW_DATA') ? OPENSSL_RAW_DATA : true;
        $expected = openssl_encrypt($input, 'aes-128-ctr', $key, $options, $iv);

        $result = '';
        $pos = 0;
        foreach ($test as $len) {
            $result.= $aes->$op(substr($input, $pos, $len));
            $pos+= $len;
        }

        $this->assertTrue($aes->openssl_emulate_ctr);
        $this->assertSame(bin2hex($expected), bin2hex($result));
    }
}

class OpenSSLEmulatedCTRTest_AES extends AES
{
    function _openssl_translate_mode()
    {
        return $this->mode == self::MODE_CTR ? 'unavailable' : parent::_openssl_translate_mode();
    }
}
