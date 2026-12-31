<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\File\CMS;

use phpseclib4\Crypt\EC;
use phpseclib4\Exception\{InvalidStateException, LengthException};
use phpseclib4\File\ASN1\Types\OID;
use phpseclib4\File\CMS;
use phpseclib4\File\X509;
use phpseclib4\Tests\PhpseclibTestCase;

use function hex2bin;
use function str_repeat;

final class EncryptedDataTest extends PhpseclibTestCase
{
    public function testDecrypt(): void
    {
        // generated thusly:
        // openssl cms -EncryptedData_encrypt -in plaintext.txt -out encrypted.p7m -outform PEM -aes256 -secretkey 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF
        $cms = CMS::load('-----BEGIN CMS-----
MFAGCSqGSIb3DQEHBqBDMEECAQAwPAYJKoZIhvcNAQcBMB0GCWCGSAFlAwQBKgQQ
lHt+YbD7A18NJVeJgx0R9IAQKnjC5UnRa0hP1rdkZs+Y5Q==
-----END CMS-----');
        $this->assertInstanceOf(OID::class, $cms['contentType']);
        $this->assertNotContains('recipientInfos', $cms['content']);
        $decrypted = $cms->withKey(hex2bin('00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF'))->decrypt();
        $this->assertSame("hello, world!\r\n", $decrypted);
    }

    public function testEncrypt(): void
    {
        $plaintext = 'asdfasdfsadf';
        $key = str_repeat('x', 16);
        CMS\EncryptedData::setIterationCount(1024);
        $cms = new CMS\EncryptedData($plaintext, key: $key);
        $decrypted = CMS::load("$cms")->withKey($key)->decrypt();
        $this->assertSame($plaintext, $decrypted);
        CMS\EncryptedData::setIterationCount(2048);
    }

    public function testKeyLength(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MFAGCSqGSIb3DQEHBqBDMEECAQAwPAYJKoZIhvcNAQcBMB0GCWCGSAFlAwQBKgQQ
lHt+YbD7A18NJVeJgx0R9IAQKnjC5UnRa0hP1rdkZs+Y5Q==
-----END CMS-----');
        $this->assertSame(32, $cms->getKeyLengthInBytes());
    }

    public function testKeyLengthWithPassword(): void
    {
        $this->expectException(LengthException::class);
        $cms = new CMS\EncryptedData('hello, world!', 'aes256-CBC-PAD');
        $cms->createNewRecipientFromPassword('correct horse battery staple', 'aes128-CBC-PAD');
    }

    public function testPasswordRecipientRequiresLoadedContentEncryptionKey(): void
    {
        $this->expectException(InvalidStateException::class);

        CMS\EncryptedData::load([])->createNewRecipientFromPassword('password');
    }

    public function testKEKRecipientRequiresLoadedContentEncryptionKey(): void
    {
        $this->expectException(InvalidStateException::class);

        CMS\EncryptedData::load([])->createNewRecipientFromKeyWithIdentifier(str_repeat('a', 16), 'id');
    }

    public function testX509RecipientRequiresLoadedContentEncryptionKey(): void
    {
        $this->expectException(InvalidStateException::class);

        $x509 = new X509(EC::createKey('nistp256')->getPublicKey());
        CMS\EncryptedData::load([])->createNewRecipientFromX509($x509);
    }

    public function testNewEncryptedDataIsEncoded(): void
    {
        $cms = new CMS\EncryptedData('hello, world!');
        $encoded = $cms->getEncoded();
        $this->assertTrue($cms->hasEncoded());
        $this->assertSame('hello, world!', CMS::load($encoded)->withKey($cms->getKey())->decrypt());
    }
}
