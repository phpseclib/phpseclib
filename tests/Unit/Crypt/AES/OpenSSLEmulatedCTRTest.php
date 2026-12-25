<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\AES;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Crypt\AES;
use phpseclib4\Crypt\Common\SymmetricKey;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_sum;
use function bin2hex;
use function chr;
use function in_array;
use function openssl_encrypt;
use function openssl_get_cipher_methods;
use function str_repeat;
use function substr;

final class OpenSSLEmulatedCTRTest extends PhpseclibTestCase
{
    /**
     * @return list<array{string, list<int>}>
     */
    public static function emulatedCTRCombos(): array
    {
        $combos = [
            [1, 3],
            [3, 6, 7],
            [15, 4],
            [3, 6, 10, 16],
            [16, 16],
            [3, 6, 7, 16],
            [16, 3, 6, 7],
            [8, 24],
            [31, 31],
            [17, 33, 50],
            [2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
            [0, 3, 0, 5],
        ];

        $result = [];
        foreach ($combos as $combo) {
            foreach (['encrypt', 'decrypt'] as $op) {
                $result[] = [$op, $combo];
            }
        }

        return $result;
    }

    /**
     * OpenSSL doesn't support CTR mode for every cipher phpseclib does so phpseclib emulates it with ECB for those
     * ciphers. Since AES-CTR is supported by OpenSSL the emulation is forced by making AES ask OpenSSL for a CTR
     * cipher that doesn't exist.
     *
     * @param list<int> $test
     */
    #[DataProvider('emulatedCTRCombos')]
    public function testContinuousBuffer(string $op, array $test): void
    {
        $key = str_repeat('a', 16);
        $iv = str_repeat('x', 16);

        self::requireInternals(SymmetricKey::class);
        $aes = new class ('ctr') extends AES {
            protected function openssl_translate_mode(): ?string
            {
                return $this->mode === self::MODE_CTR ? 'unavailable' : parent::openssl_translate_mode();
            }
        };
        $aes->setPreferredEngine('OpenSSL');
        $aes->enableContinuousBuffer();
        $aes->setKey($key);
        $aes->setIV($iv);
        if ($aes->getEngine() !== 'OpenSSL' || !in_array('aes-128-ctr', openssl_get_cipher_methods())) {
            self::markTestSkipped('Unable to initialize OpenSSL engine');
        }

        $input = '';
        for ($i = 0; $i < array_sum($test); $i++) {
            $input .= chr($i);
        }
        // CTR mode encryption and decryption are the same operation
        $expected = openssl_encrypt($input, 'aes-128-ctr', $key, OPENSSL_RAW_DATA, $iv);

        $result = '';
        $pos = 0;
        foreach ($test as $len) {
            $result .= $aes->{$op}(substr($input, $pos, $len));
            $pos += $len;
        }

        $this->assertTrue(self::getVar($aes, 'openssl_emulate_ctr'));
        $this->assertSame(bin2hex($expected), bin2hex($result));
    }
}
