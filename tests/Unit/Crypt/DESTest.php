<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright MMXIII Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt;

use phpseclib4\Crypt\DES;
use phpseclib4\Exception\LengthException;
use phpseclib4\Tests\PhpseclibTestCase;

use function pack;

// the AES tests establish the correctness of the modes of operation. this test is intended to establish the consistency of
// key and iv padding between the multiple engines
final class DESTest extends PhpseclibTestCase
{
    public function testEncryptPadding(): void
    {
        $engines = [
            'PHP',
            'Eval',
            'OpenSSL',
        ];

        foreach ($engines as $engine) {
            $des = new DES('cbc');
            $des->setKey("d\0\0\0\0\0\0\0");
            $des->setIV("d\0\0\0\0\0\0\0");
            if (!$des->isValidEngine($engine)) {
                self::markTestSkipped("Unable to initialize $engine engine");
            }
            $des->setPreferredEngine($engine);

            $result = pack('H*', '3e7613642049af1e');

            $test = $des->encrypt('d');
            $this->assertSame($result, $test, "Failed asserting that the $engine engine produced the correct result");
        }
    }

    public function testDecryptPadding(): void
    {
        $engines = [
            'PHP',
            'Eval',
            'OpenSSL',
        ];

        foreach ($engines as $engine) {
            $des = new DES('cbc');
            $des->setKey("\0\0\0\0\0\0\0\0");
            $des->setIV("\0\0\0\0\0\0\0\0");
            $des->disablePadding();
            if (!$des->isValidEngine($engine)) {
                self::markTestSkipped("Unable to initialize $engine engine");
            }
            $des->setPreferredEngine($engine);

            $result = pack('H*', '79b305d1ce555221');

            $test = $des->decrypt("d\0\0\0\0\0\0\0");
            $this->assertSame($result, $test, "Failed asserting that the $engine engine produced the correct result");
        }
    }

    public function testSetPasswordKeyLength(): void
    {
        $des = new DES('cbc');
        $des->setPassword('password', 'pbkdf2', 'sha256', 'salt', 1000, 8);

        // setKeyLength() rejects it before the key is derived. setKey() would only reject it afterwards
        $this->expectException(LengthException::class);
        $this->expectExceptionMessage('Key size of 72 bits is not supported');
        (new DES('cbc'))->setPassword('password', 'pbkdf2', 'sha256', 'salt', 1000, 9);
    }
}
