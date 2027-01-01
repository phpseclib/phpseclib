<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2013-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\AES;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Crypt\AES;
use phpseclib4\Crypt\Rijndael;
use phpseclib4\Exception\BadDecryptionException;
use phpseclib4\Exception\InvalidStateException;
use phpseclib4\Exception\LengthException;
use phpseclib4\Exception\ResourceLimitException;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_filter;
use function bin2hex;
use function count;
use function implode;
use function pack;
use function str_pad;
use function str_repeat;
use function strlen;
use function substr;

abstract class TestCase extends PhpseclibTestCase
{
    protected string $engine;

    private function _checkEngine(AES $aes): void
    {
        if ($aes->getEngine() != $this->engine) {
            self::markTestSkipped('Unable to initialize ' . $this->engine . ' engine');
        }
    }

    /**
     * Produces all combinations of test values.
     *
     * @return list<array{string, string, string, string}>
     */
    public static function continuousBufferCombos(): array
    {
        $modes = [
            'ctr',
            'ofb',
            'cfb',
            'cfb8',
            'ofb8',
        ];
        $plaintexts = [
            '',
            '12345678901234567', // https://github.com/phpseclib/phpseclib/issues/39
            "\xDE\xAD\xBE\xAF",
            ':-):-):-):-):-):-)', // https://github.com/phpseclib/phpseclib/pull/43
        ];
        $ivs = [
            str_repeat("\0", 16),
            str_pad('test123', 16, "\0"),
        ];
        $keys = [
            str_repeat("\0", 16),
            str_pad(':-8', 16, "\0"), // https://github.com/phpseclib/phpseclib/pull/43
            str_pad('FOOBARZ', 16, "\0"),
        ];

        $result = [];

        foreach ($modes as $mode) {
            foreach ($plaintexts as $plaintext) {
                foreach ($ivs as $iv) {
                    foreach ($keys as $key) {
                        $result[] = [$mode, $plaintext, $iv, $key];
                    }
                }
            }
        }

        return $result;
    }

    #[DataProvider('continuousBufferCombos')]
    public function testEncryptDecryptWithContinuousBuffer(string $mode, string $plaintext, string $iv, string $key): void
    {
        $aes = new AES($mode);
        $aes->setPreferredEngine($this->engine);
        $aes->enableContinuousBuffer();
        $aes->setIV($iv);
        $aes->setKey($key);

        $this->_checkEngine($aes);

        $actual = '';
        for ($i = 0, $strlen = strlen($plaintext); $i < $strlen; ++$i) {
            $actual .= $aes->decrypt($aes->encrypt($plaintext[$i]));
        }

        $this->assertSame($plaintext, $actual);
    }

    public function testPoly1305Decrypt(): void
    {
        $key = str_repeat('K', 16);
        $iv = str_repeat('I', 16);
        $poly1305Key = str_repeat('M', 32);

        foreach (['authenticated plaintext', ''] as $plaintext) {
            $encryptor = new AES('ctr');
            $encryptor->setPreferredEngine($this->engine);
            $encryptor->setKey($key);
            $encryptor->setIV($iv);
            $encryptor->setPoly1305Key($poly1305Key);
            $ciphertext = $encryptor->encrypt($plaintext);
            $encryptor->enablePoly1305();
            $tag = $encryptor->getTag();

            $decryptor = new AES('ctr');
            $decryptor->setPreferredEngine($this->engine);
            $decryptor->setKey($key);
            $decryptor->setIV($iv);
            $decryptor->setPoly1305Key($poly1305Key);
            $decryptor->setTag($tag);

            $this->_checkEngine($decryptor);
            $this->assertSame($plaintext, $decryptor->decrypt($ciphertext));

            if ($plaintext !== '') {
                $invalidDecryptor = new AES('ctr');
                $invalidDecryptor->setPreferredEngine($this->engine);
                $invalidDecryptor->setKey($key);
                $invalidDecryptor->setIV($iv);
                $invalidDecryptor->setPoly1305Key($poly1305Key);
                $invalidDecryptor->setTag(str_repeat("\0", 16));
                $this->_checkEngine($invalidDecryptor);

                $rejected = false;
                try {
                    $invalidDecryptor->decrypt($ciphertext);
                } catch (BadDecryptionException) {
                    $rejected = true;
                }
                $this->assertTrue($rejected, 'An incorrect Poly1305 tag must be rejected');
            }
        }
    }

    public function testBcryptPasswordUsesDefaultKeyLength(): void
    {
        if (PHP_INT_SIZE === 4) {
            self::markTestSkipped('bcrypt is not supported on 32-bit PHP');
        }

        $encryptor = new AES('ctr');
        $encryptor->setPreferredEngine($this->engine);
        // the default of 16 rounds takes seconds
        $encryptor->setPassword('password', 'bcrypt', 'salt', 2);
        $ciphertext = $encryptor->encrypt('password-derived key');

        $decryptor = new AES('ctr');
        $decryptor->setPreferredEngine($this->engine);
        $decryptor->setPassword('password', 'bcrypt', 'salt', 2);

        $this->assertSame('password-derived key', $decryptor->decrypt($ciphertext));
    }

    #[Group('github451')]
    public function testKeyPaddingRijndael(): void
    {
        // this test case is from the following URL:
        // https://web.archive.org/web/20070209120224/http://fp.gladman.plus.com/cryptography_technology/rijndael/aesdvec.zip

        $aes = new Rijndael('cbc');
        $aes->setPreferredEngine($this->engine);
        $aes->disablePadding();
        $aes->setKey(pack('H*', '2b7e151628aed2a6abf7158809cf4f3c762e7160')); // 160-bit key. Valid in Rijndael.
        $aes->setIV(str_repeat("\0", 16));
        //$this->_checkEngine($aes); // should only work in internal mode
        $ciphertext = $aes->encrypt(pack('H*', '3243f6a8885a308d313198a2e0370734'));
        $this->assertSame($ciphertext, pack('H*', '231d844639b31b412211cfe93712b880'));
    }

    #[Group('github451')]
    public function testKeyPaddingAES(): void
    {
        $this->expectException(LengthException::class);

        // same as the above - just with a different ciphertext

        $aes = new AES('cbc');
        $aes->setPreferredEngine($this->engine);
        $aes->disablePadding();
        $aes->setKey(pack('H*', '2b7e151628aed2a6abf7158809cf4f3c762e7160')); // 160-bit key. supported by Rijndael - not AES
        $aes->setIV(str_repeat("\0", 16));
        $this->_checkEngine($aes);
        $ciphertext = $aes->encrypt(pack('H*', '3243f6a8885a308d313198a2e0370734'));
        $this->assertSame($ciphertext, pack('H*', 'c109292b173f841b88e0ee49f13db8c0'));
    }

    /**
     * Produces all combinations of test values.
     *
     * @return list<array{string, string, list<int>}>
     */
    public static function continuousBufferBatteryCombos(): array
    {
        $modes = [
            'ctr',
            'ofb',
            'cfb',
            'cfb8',
            'ofb8',
        ];

        $combos = [
            [16],
            [17],
            [1, 16],
            [3, 6, 7], // (3 to test the openssl_encrypt call and the buffer creation, 6 to test the exclusive use of the buffer and 7 to test the buffer's exhaustion and recreation)
            [15, 4], // (15 to test openssl_encrypt call and buffer creation and 4 to test something that spans multiple blocks)
            [3, 6, 10, 16], // this is why the strlen check in the buffer-only code was needed
            [16, 16], // two full size blocks
            [3, 6, 7, 16], // partial block + full size block
            [16, 3, 6, 7],
            [8, 24], // a partial block, then the rest of that block and a full block in one call
            [3, 0, 29], // an empty message with a partial block pending, then the rest of that block and a full one
            // a few others just for fun
            [32,32],
            [31,31],
            [17,17],
            [99, 99],
        ];

        $result = [];

        foreach ($modes as $mode) {
            foreach ($combos as $combo) {
                foreach (['encrypt', 'decrypt'] as $op) {
                    $result[] = [$op, $mode, $combo];
                }
            }
        }

        return $result;
    }

    /**
     * @return array<int, array{string, string, list<int>}>
     */
    public static function continuousBufferBatteryCombosWithoutSingleCombos(): array
    {
        return array_filter(self::continuousBufferBatteryCombos(), static fn (array $continuousBufferBatteryCombo): bool => count($continuousBufferBatteryCombo[2]) > 1);
    }

    /**
     * @param list<int> $test
     */
    #[DataProvider('continuousBufferBatteryCombos')]
    public function testContinuousBufferBattery(string $op, string $mode, array $test): void
    {
        $iv = str_repeat('x', 16);
        $key = str_repeat('a', 16);

        $aes = new AES($mode);
        $aes->setPreferredEngine($this->engine);
        $aes->setKey($key);
        $aes->setIV($iv);

        $this->_checkEngine($aes);

        $str = '';
        $result = '';
        foreach ($test as $len) {
            $temp = str_repeat('d', $len);
            $str .= $temp;
        }

        $c1 = $aes->{$op}($str);

        $aes = new AES($mode);
        $aes->setPreferredEngine($this->engine);
        $aes->enableContinuousBuffer();
        $aes->setKey($key);
        $aes->setIV($iv);

        $this->_checkEngine($aes);

        foreach ($test as $len) {
            $temp = str_repeat('d', $len);
            $output = $aes->{$op}($temp);
            $result .= $output;
        }

        $c2 = $result;

        $this->assertSame(bin2hex($c1), bin2hex($c2));
    }

    #[DataProvider('continuousBufferEmptyStringCombos')]
    public function testContinuousBufferEmptyString(string $op, string $mode): void
    {
        $getInstance = function () use ($mode): AES {
            $aes = new AES($mode);
            $aes->setPreferredEngine($this->engine);
            $aes->setKey(str_repeat('a', 16));
            $aes->setIV(str_repeat('x', 16));
            $aes->disablePadding();
            $this->_checkEngine($aes);

            return $aes;
        };

        $expected = $getInstance()->{$op}(str_repeat('d', 32));

        $aes = $getInstance();
        $aes->enableContinuousBuffer();
        $actual = '';
        foreach ([0, 16, 0, 16] as $len) {
            $actual .= $aes->{$op}(str_repeat('d', $len));
        }

        $this->assertSame(bin2hex($expected), bin2hex($actual));
    }

    /**
     * @return list<array{string, string}>
     */
    public static function continuousBufferEmptyStringCombos(): array
    {
        $result = [];
        foreach (['cbc', 'ctr', 'ofb', 'cfb', 'cfb8'] as $mode) {
            $result[] = ['encrypt', $mode];
            $result[] = ['decrypt', $mode];
        }

        return $result;
    }

    /**
     * Pretty much the same as testContinuousBufferBattery with the caveat that continuous mode is not enabled.
     *
     * @param list<int> $test
     */
    #[DataProvider('continuousBufferBatteryCombosWithoutSingleCombos')]
    public function testNonContinuousBufferBattery(string $op, string $mode, array $test): void
    {
        $iv = str_repeat('x', 16);
        $key = str_repeat('a', 16);

        $aes = new AES($mode);
        $aes->setPreferredEngine($this->engine);
        $aes->setKey($key);
        $aes->setIV($iv);

        $this->_checkEngine($aes);

        $str = '';
        $result = '';
        foreach ($test as $len) {
            $temp = str_repeat('d', $len);
            $str .= $temp;
        }

        $c1 = $aes->{$op}($str);

        $aes = new AES($mode);
        $aes->setPreferredEngine($this->engine);
        $aes->setKey($key);
        $aes->setIV($iv);

        $this->_checkEngine($aes);

        foreach ($test as $len) {
            $temp = str_repeat('d', $len);
            $output = $aes->{$op}($temp);
            $result .= $output;
        }

        $c2 = $result;

        $this->assertNotSame(bin2hex($c1), bin2hex($c2));
    }

    // from http://csrc.nist.gov/groups/STM/cavp/documents/aes/AESAVS.pdf#page=16
    public function testGFSBox128(): void
    {
        $aes = new AES('cbc');

        $aes->setKey(pack('H*', '00000000000000000000000000000000'));
        $aes->setIV(pack('H*', '00000000000000000000000000000000'));
        $aes->disablePadding();

        $aes->setPreferredEngine($this->engine);
        $this->_checkEngine($aes);

        $result = bin2hex($aes->encrypt(pack('H*', 'f34481ec3cc627bacd5dc3fb08f273e6')));
        $this->assertSame('0336763e966d92595a567cc9ce537f5e', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '9798c4640bad75c7c3227db910174e72')));
        $this->assertSame('a9a1631bf4996954ebc093957b234589', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '96ab5c2ff612d9dfaae8c31f30c42168')));
        $this->assertSame('ff4f8391a6a40ca5b25d23bedd44a597', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '6a118a874519e64e9963798a503f1d35')));
        $this->assertSame('dc43be40be0e53712f7e2bf5ca707209', $result);
        $result = bin2hex($aes->encrypt(pack('H*', 'cb9fceec81286ca3e989bd979b0cb284')));
        $this->assertSame('92beedab1895a94faa69b632e5cc47ce', $result);
        $result = bin2hex($aes->encrypt(pack('H*', 'b26aeb1874e47ca8358ff22378f09144')));
        $this->assertSame('459264f4798f6a78bacb89c15ed3d601', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '58c8e00b2631686d54eab84b91f0aca1')));
        $this->assertSame('08a4e2efec8a8e3312ca7460b9040bbf', $result);
    }

    public function testGFSBox192(): void
    {
        $aes = new AES('cbc');

        $aes->setKey(pack('H*', '000000000000000000000000000000000000000000000000'));
        $aes->setIV(pack('H*', '00000000000000000000000000000000'));
        $aes->disablePadding();

        $aes->setPreferredEngine($this->engine);
        $this->_checkEngine($aes);

        $result = bin2hex($aes->encrypt(pack('H*', '1b077a6af4b7f98229de786d7516b639')));
        $this->assertSame('275cfc0413d8ccb70513c3859b1d0f72', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '9c2d8842e5f48f57648205d39a239af1')));
        $this->assertSame('c9b8135ff1b5adc413dfd053b21bd96d', $result);
        $result = bin2hex($aes->encrypt(pack('H*', 'bff52510095f518ecca60af4205444bb')));
        $this->assertSame('4a3650c3371ce2eb35e389a171427440', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '51719783d3185a535bd75adc65071ce1')));
        $this->assertSame('4f354592ff7c8847d2d0870ca9481b7c', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '26aa49dcfe7629a8901a69a9914e6dfd')));
        $this->assertSame('d5e08bf9a182e857cf40b3a36ee248cc', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '941a4773058224e1ef66d10e0a6ee782')));
        $this->assertSame('067cd9d3749207791841562507fa9626', $result);
    }

    public function testGFSBox256(): void
    {
        $aes = new AES('cbc');

        $aes->setKey(pack('H*', '00000000000000000000000000000000' . '00000000000000000000000000000000'));
        $aes->setIV(pack('H*', '00000000000000000000000000000000'));
        $aes->disablePadding();

        $aes->setPreferredEngine($this->engine);
        $this->_checkEngine($aes);

        $result = bin2hex($aes->encrypt(pack('H*', '014730f80ac625fe84f026c60bfd547d')));
        $this->assertSame('5c9d844ed46f9885085e5d6a4f94c7d7', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '0b24af36193ce4665f2825d7b4749c98')));
        $this->assertSame('a9ff75bd7cf6613d3731c77c3b6d0c04', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '761c1fe41a18acf20d241650611d90f1')));
        $this->assertSame('623a52fcea5d443e48d9181ab32c7421', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '8a560769d605868ad80d819bdba03771')));
        $this->assertSame('38f2c7ae10612415d27ca190d27da8b4', $result);
        $result = bin2hex($aes->encrypt(pack('H*', '91fbef2d15a97816060bee1feaa49afe')));
        $this->assertSame('1bc704f1bce135ceb810341b216d7abe', $result);
    }

    public function testGetKeyLengthDefault(): void
    {
        $aes = new AES('cbc');
        $this->assertSame(128, $aes->getKeyLength());
        $this->assertSame(16, $aes->getKeyLengthInBytes());
    }

    public function testGetKeyLengthWith192BitKey(): void
    {
        $aes = new AES('cbc');
        $aes->setKey(str_repeat('a', 24));
        $this->assertSame(192, $aes->getKeyLength());
        $this->assertSame(24, $aes->getKeyLengthInBytes());
    }

    public function testSetKeyLengthWithLargerKey(): void
    {
        $this->expectException(LengthException::class);

        $aes = new AES('cbc');
        $aes->setKeyLength(128);
        $aes->setKey(str_repeat('a', 24));
        $aes->setIV(str_repeat("\0", 16));
        $this->assertSame(128, $aes->getKeyLength());
        $ciphertext = bin2hex($aes->encrypt('a'));
        $this->assertSame('82b7b068dfc60ed2a46893b69fecd6c2', $ciphertext);
        $this->assertSame(128, $aes->getKeyLength());
    }

    public function testSetKeyLengthWithSmallerKey(): void
    {
        $this->expectException(LengthException::class);

        $aes = new AES('cbc');
        $aes->setKeyLength(256);
        $aes->setKey(str_repeat('a', 16));
        $aes->setIV(str_repeat("\0", 16));
        $this->assertSame(256, $aes->getKeyLength());
        $ciphertext = bin2hex($aes->encrypt('a'));
        $this->assertSame('fd4250c0d234aa7e1aa592820aa8406b', $ciphertext);
        $this->assertSame(256, $aes->getKeyLength());
    }

    #[Group('github938')]
    public function testContinuousBuffer(): void
    {
        $aes = new AES('cbc');
        $aes->disablePadding();
        $aes->enableContinuousBuffer();
        $aes->setIV(pack('H*', '0457bdb4a6712986688349a29eb82535'));
        $aes->setKey(pack('H*', '00d596e2c8189b2592fac358e7396ad2'));
        $aes->decrypt(pack('H*', '9aa234ea7c750a8109a0f32d768b964e'));
        $plaintext = $aes->decrypt(pack('H*', '0457bdb4a6712986688349a29eb82535'));
        $expected = pack('H*', '6572617574689e1be8d2d8d43c594cf3');
        $this->assertSame($plaintext, $expected);
    }

    public function testECBDecrypt(): void
    {
        $aes = new AES('ecb');
        $aes->setPreferredEngine($this->engine);
        $aes->setKey(str_repeat('x', 16));

        $this->_checkEngine($aes);

        $plaintext = str_repeat('a', 16);

        $actual = $aes->decrypt($aes->encrypt($plaintext));

        $this->assertSame($plaintext, $actual);
    }

    public function testNoKey(): void
    {
        $this->expectException(InvalidStateException::class);

        $aes = new AES('cbc');
        $aes->setPreferredEngine($this->engine);
        $aes->setIV(str_repeat('x', 16));

        $aes->encrypt(str_repeat('a', 16));
    }

    public function testNoIVRepeatedEncryptAndDecrypt(): void
    {
        $aes = new AES('cbc');
        $aes->setPreferredEngine($this->engine);
        $aes->setKey(str_repeat('x', 16));
        $this->_checkEngine($aes);

        for ($i = 0; $i < 2; ++$i) {
            $this->assertMissingIVException(static fn (): string => $aes->encrypt('x'));
        }

        $aes = new AES('cbc');
        $aes->setPreferredEngine($this->engine);
        $aes->setKey(str_repeat('x', 16));
        $this->_checkEngine($aes);

        for ($i = 0; $i < 2; ++$i) {
            $this->assertMissingIVException(static fn (): string => $aes->decrypt(str_repeat('x', 16)));
        }
    }

    public function testNoIVSetupFailureCanRecoverForEncryption(): void
    {
        $aes = new AES('cbc');
        $aes->setPreferredEngine($this->engine);
        $aes->setKey(str_repeat('x', 16));
        $this->_checkEngine($aes);

        $this->assertMissingIVException(static fn (): string => $aes->encrypt('x'));
        $this->assertMissingIVException(static fn (): string => $aes->encrypt('x'));

        $aes->setIV(str_repeat('y', 16));
        $plaintext = 'retry after failed encryption setup';
        $this->assertSame($plaintext, $aes->decrypt($aes->encrypt($plaintext)));
    }

    public function testNoIVSetupFailureCanRecoverForDecryption(): void
    {
        $key = str_repeat('x', 16);
        $iv = str_repeat('y', 16);
        $plaintext = 'retry after failed decryption setup';

        $encryptor = new AES('cbc');
        $encryptor->setPreferredEngine($this->engine);
        $encryptor->setKey($key);
        $encryptor->setIV($iv);
        $this->_checkEngine($encryptor);
        $ciphertext = $encryptor->encrypt($plaintext);

        $decryptor = new AES('cbc');
        $decryptor->setPreferredEngine($this->engine);
        $decryptor->setKey($key);
        $this->_checkEngine($decryptor);

        $this->assertMissingIVException(static fn (): string => $decryptor->decrypt($ciphertext));
        $this->assertMissingIVException(static fn (): string => $decryptor->decrypt($ciphertext));

        $decryptor->setIV($iv);
        $this->assertSame($plaintext, $decryptor->decrypt($ciphertext));
    }

    public function testRijndaelSetupFailureRemainsRetryable(): void
    {
        $rijndael = new Rijndael('cbc');
        $rijndael->setPreferredEngine('PHP');
        $rijndael->setKey(str_repeat('x', 16));
        $rijndael->setIV(str_repeat('y', 16));
        $rijndael->setBlockLength(192);

        for ($i = 0; $i < 2; ++$i) {
            try {
                $rijndael->encrypt('x');
                self::fail('Expected an IV length exception for the old IV');
            } catch (LengthException $e) {
                $this->assertSame('The IV length (16) does not match the block size (24)', $e->getMessage());
            }
        }

        $rijndael->setIV(str_repeat('z', 24));
        $plaintext = 'retry after Rijndael setup failure';
        $this->assertSame($plaintext, $rijndael->decrypt($rijndael->encrypt($plaintext)));
    }

    private function assertMissingIVException(callable $operation): void
    {
        try {
            $operation();
        } catch (InvalidStateException $e) {
            $this->assertSame('No IV has been defined - call setIV() first', $e->getMessage());
            return;
        }

        self::fail('Expected an InvalidStateException for the missing IV');
    }

    public function testMiscFunctions(): void
    {
        $aes = new AES('cbc');
        $this->assertSame('cbc', $aes->getMode());
        $this->assertFalse($aes->continuousBufferEnabled());
        $aes->setMetaData('test', 'zzz');
        $this->assertTrue($aes->hasMetaData('test'));
        $this->assertIsString($aes->getMetaData('test'));
        $aes->deleteMetaData('test');
        $this->assertFalse($aes->hasMetaData('test'));
        $aes->setKey(str_repeat('x', 16));
        $aes->setIV(str_repeat('x', 16));
        $ciphertext1 = $aes->encrypt(str_repeat('x', 16));
        $aes->disablePadding();
        $ciphertext2 = $aes->encrypt(str_repeat('x', 16));
        $this->assertNotSame($ciphertext1, $ciphertext2);
        $aes->enablePadding();
        $ciphertext3 = $aes->encrypt(str_repeat('x', 16));
        $this->assertSame($ciphertext1, $ciphertext3);
    }

    public function testBlockLength(): void
    {
        if ($this->engine === 'OpenSSL') {
            self::markTestSkipped('OpenSSL does not support block lengths other than 128');
        }
        $aes = new Rijndael('cbc');
        $aes->setPreferredEngine($this->engine);
        $aes->setBlockLength(256);
        $aes->setKey(str_repeat('x', 16));
        $aes->setIV(str_repeat('x', 32));
        $ciphertext = bin2hex($aes->encrypt(str_repeat('x', 32)));
        $expected = 'ba25bbbbe12e460f6dd9d49b065b6b13b79f613e8b8daff114bd99426794e013ed7983adfd27683c1a60593b5dcb1f4e02a9d384bfd20e1bd550d43566b99ade';
        $this->assertSame($expected, $ciphertext);
    }

    public function testLargeBCryptRounds(): void
    {
        $aes = new AES('cbc');
        $this->expectException(ResourceLimitException::class);
        $aes->setPassword('password', 'bcrypt', '', 1000);
    }

    /**
     * The expected ciphertexts were computed with OpenSSL alone:
     *
     * openssl kdf -keylen 16 -kdfopt digest:SHA1 -kdfopt hexpass:<BMPString password> -kdfopt hexsalt:<salt>
     *     -kdfopt iter:1000 -kdfopt id:1 PKCS12KDF (id:2 for the IV)
     * printf 'attack at dawn' | openssl enc -aes-128-cbc -K <key> -iv <iv>
     *
     * @return list<array{string, string, string, string}>
     */
    public static function pkcs12PasswordCombos(): array
    {
        return [
            ['sha1', 'password', 'saltsalt', '1bebce10b35ab79749170f1f135658d8'],
            // passwords longer than 31 characters and salts longer than 64 bytes span more than one SHA-1 block
            ['sha1', str_repeat('0123456789', 4), 'saltsalt', 'ba86d7ba99ff9832bbc0facc549749c3'],
            ['sha1', 'password', str_repeat('0123456789ab', 6), 'e0bfd2ae45ea1759e322704a2d260679'],
            // SHA-512 has a 128 byte block
            ['sha512', str_repeat('abcdefghij', 7), 'saltsalt', '4a1ad0cfcec25993faee7522f121085d'],
        ];
    }

    #[DataProvider('pkcs12PasswordCombos')]
    public function testPKCS12Password(string $hash, string $password, string $salt, string $expected): void
    {
        $aes = new AES('cbc');
        $aes->setPreferredEngine($this->engine);
        $aes->setPassword($password, 'pkcs12', $hash, $salt, 1000);

        $this->_checkEngine($aes);

        $this->assertSame($expected, bin2hex($aes->encrypt('attack at dawn')));
    }

    private function poly1305AES(?string $poly1305Key): AES
    {
        $aes = new AES('ctr');
        $aes->setPreferredEngine($this->engine);
        $aes->setKey(str_repeat('k', 16));
        $aes->setIV(str_repeat('i', 16));
        if ($poly1305Key === null) {
            $aes->enablePoly1305();
        } else {
            $aes->setPoly1305Key($poly1305Key);
        }
        $this->_checkEngine($aes);
        return $aes;
    }

    public function testPoly1305WithoutKey(): void
    {
        // only ChaCha20 and Salsa20 can make their own Poly1305 key. without one, decrypt() used to return the plaintext
        // without checking the tag
        $aes = $this->poly1305AES(null);
        $aes->setTag(str_repeat("\0", 16));
        try {
            $aes->decrypt('tampered ciphertext');
            $this->fail('InvalidStateException should have been thrown');
        } catch (InvalidStateException $e) {
            $this->assertSame('Poly1305 key has not been set - call setPoly1305Key() first', $e->getMessage());
        }

        $this->expectException(InvalidStateException::class);
        $this->poly1305AES(null)->encrypt('plaintext');
    }

    public function testPoly1305WithKey(): void
    {
        // encrypt() and decrypt() used to disable Poly1305 on the object itself vs the copy they made of it, which
        // made getTag() and setTag() throw exceptions after the first message and, for decrypt(), the plaintext was
        // never set
        $key = str_repeat('p', 32);
        $encryptor = $this->poly1305AES($key);
        $decryptor = $this->poly1305AES($key);
        foreach (['first message', 'second message'] as $plaintext) {
            $ciphertext = $encryptor->encrypt($plaintext);
            // the full tag is used for the first message and a truncated one for the second
            $tag = $encryptor->getTag($plaintext === 'first message' ? 16 : 8);

            $decryptor->setTag(str_repeat("\0", 16));
            try {
                $decryptor->decrypt($ciphertext);
                $this->fail('BadDecryptionException should have been thrown');
            } catch (BadDecryptionException) {
            }

            $decryptor->setTag($tag);
            $this->assertSame($plaintext, $decryptor->decrypt($ciphertext));
        }
    }

    public function testPoly1305WithContinuousBuffer(): void
    {
        $plaintexts = ['first message', 'second message', 'third message'];
        $aes = new AES('ctr');
        $aes->setKey(str_repeat('k', 16));
        $aes->setIV(str_repeat('i', 16));
        $expected = $aes->encrypt(implode('', $plaintexts));

        $key = str_repeat('p', 32);
        $encryptor = $this->poly1305AES($key);
        $encryptor->enableContinuousBuffer();
        $decryptor = $this->poly1305AES($key);
        $decryptor->enableContinuousBuffer();

        $actual = '';
        foreach ($plaintexts as $plaintext) {
            $ciphertext = $encryptor->encrypt($plaintext);
            $decryptor->setTag($encryptor->getTag());
            $this->assertSame($plaintext, $decryptor->decrypt($ciphertext));
            $actual .= $ciphertext;
        }
        $this->assertSame(bin2hex($expected), bin2hex($actual));
    }

    public function testCloneHasItsOwnState(): void
    {
        $aes = new AES('ctr');
        $aes->setPreferredEngine($this->engine);
        $aes->setKey(str_repeat('k', 16));
        $aes->setIV(str_repeat('i', 16));
        $this->_checkEngine($aes);
        $expected = $aes->encrypt('first message, second message');

        $aes->enableContinuousBuffer();
        $first = $aes->encrypt('first message, ');
        $clone = clone $aes;
        $rekeyed = clone $aes;
        $rekeyed->setKey(str_repeat('r', 16));
        $rekeyed->encrypt('second message');

        foreach ([$aes, $clone] as $cipher) {
            $this->assertSame(bin2hex($expected), bin2hex($first . $cipher->encrypt('second message')));
        }

        $clone->setIV(str_repeat('i', 16));
        $this->assertSame(bin2hex($expected), bin2hex($clone->encrypt('first message, second message')));
    }

    public function testCipherIsFreedWithoutTheGarbageCollector(): void
    {
        $aes = new AES('ctr');
        $aes->setPreferredEngine($this->engine);
        $aes->setKey(str_repeat('k', 16));
        $aes->setIV(str_repeat('i', 16));
        $this->_checkEngine($aes);
        $aes->decrypt($aes->encrypt('plaintext'));

        $reference = \WeakReference::create($aes);
        unset($aes);
        $this->assertNull($reference->get());
    }

    public function testGCMTruncatedTag(): void
    {
        // tags can be between 4 and 16 bytes long but decrypt() used to compare the supplied tag to the full tag
        $encryptor = new AES('gcm');
        $encryptor->setPreferredEngine($this->engine);
        $encryptor->setKey(str_repeat('k', 16));
        $encryptor->setNonce(str_repeat('n', 12));
        $this->_checkEngine($encryptor);
        $ciphertext = $encryptor->encrypt('plaintext');

        $decryptor = clone $encryptor;
        $decryptor->setTag($encryptor->getTag(8));
        $this->assertSame('plaintext', $decryptor->decrypt($ciphertext));

        $decryptor->setTag(substr($encryptor->getTag(), 0, 7) . 'x');
        $this->expectException(BadDecryptionException::class);
        $decryptor->decrypt($ciphertext);
    }
}
