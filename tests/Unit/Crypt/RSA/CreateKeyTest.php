<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2015-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\RSA;

use PHPUnit\Framework\Attributes\Depends;
use phpseclib4\Crypt\RSA\Formats\Keys\OpenSSH;
use phpseclib4\Crypt\RSA;
use phpseclib4\Crypt\RSA\Formats\Keys\PKCS1;
use phpseclib4\Crypt\RSA\Formats\Keys\PKCS8;
use phpseclib4\Crypt\RSA\PrivateKey;
use phpseclib4\Crypt\RSA\PublicKey;
use phpseclib4\File\ASN1;
use phpseclib4\Math\BigInteger;
use phpseclib4\Exception\NoKeyLoadedException;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_slice;

final class CreateKeyTest extends PhpseclibTestCase
{
    /**
     * @return array{PublicKey, PrivateKey}
     */
    public function testCreateKey(): array
    {
        $privatekey = RSA::createKey(768);
        $publickey = $privatekey->getPublicKey();
        $this->assertNotEmpty("$privatekey");
        $this->assertNotEmpty("$publickey");
        $this->assertSame(768, $privatekey->getLength());
        $this->assertSame(768, $publickey->getLength());

        return [$publickey, $privatekey];
    }

    /**
     * @param array{PublicKey, PrivateKey} $args
     */
    #[Depends('testCreateKey')]
    public function testCreatedKeyHasNoComment(array $args): void
    {
        [$publickey, $privatekey] = $args;
        $this->assertNull($privatekey->getComment());
        $this->assertNull($publickey->getComment());
    }

    /**
     * @param array{PublicKey, PrivateKey} $args
     */
    #[Depends('testCreateKey')]
    public function testEncryptDecrypt(array $args): void
    {
        [$publickey, $privatekey] = $args;
        $ciphertext = $publickey->encrypt('zzz');
        $plaintext = $privatekey->decrypt($ciphertext);
        $this->assertSame('zzz', $plaintext);
    }

    public function testMultiPrime(): void
    {
        RSA::forceEngine('PHP');
        RSA::setSmallestPrime(256);
        $privatekey = RSA::createKey(1024);
        $publickey = $privatekey->getPublicKey();
        $this->assertNotEmpty($privatekey->toString('PKCS1'));
        $this->assertNotEmpty($publickey->toString('PKCS1'));
        $this->assertSame(1024, $privatekey->getLength());
        $this->assertSame(1024, $publickey->getLength());
        $r = PKCS1::load($privatekey->toString('PKCS1'));
        $this->assertCount(4, $r['primes']);
        // the last prime number could be slightly over. eg. 99 * 99 == 9801 but 10 * 10 = 100. the more numbers you're
        // multiplying the less certain you are to have each of them multiply to an n-bit number
        foreach (array_slice($r['primes'], 0, 3) as $prime) {
            $this->assertSame(256, $prime->getLength());
        }

        $rsa = RSA::load($privatekey->toString('PKCS1'));
        $this->assertInstanceOf(PrivateKey::class, $rsa);
        $signature = $rsa->sign('zzz');
        $rsa = RSA::load($rsa->getPublicKey()->toString('PKCS1'));
        $this->assertInstanceOf(PublicKey::class, $rsa);
        $this->assertTrue($rsa->verify('zzz', $signature));

        RSA::setSmallestPrime(4096);

        RSA::forceEngine();
    }

    public function test3DESPKCS8Encryption(): void
    {
        $key = RSA::createKey(768)
            ->withPassword('demo')
            ->toString('PKCS8', ['encryptionAlgorithm' => 'pbeWithSHAAnd3-KeyTripleDES-CBC']);
        $actual = PKCS8::extractEncryptionAlgorithm($key)['algorithm'];
        $this->assertEquals('pbeWithSHAAnd3-KeyTripleDES-CBC', $actual);
    }

    public function testBinaryOutput(): void
    {
        $rsa = RSA::createKey(1024);
        OpenSSH::enableBinaryOutput();
        $bin1 = $rsa->getPublicKey()->toString('OpenSSH');
        OpenSSH::disableBinaryOutput();
        $bin2 = $rsa->getPublicKey()->toString('OpenSSH', ['binary' => true]);
        $this->assertSame($bin1, $bin2);

        PKCS8::enableBinaryOutput();
        $bin1 = $rsa->getPublicKey()->toString('PKCS8');
        PKCS8::disableBinaryOutput();
        $bin2 = $rsa->getPublicKey()->toString('PKCS8', ['binary' => true]);
        $this->assertSame($bin1, $bin2);
    }

    public function testSetExponent(): void
    {
        RSA::forceEngine('PHP');
        RSA::setExponent(37); // this is what puttygen uses
        $key = RSA::createKey(1024)->toString('PKCS1');
        $key = ASN1::extractBER($key);
        $key = ASN1::decodeBER($key);
        $key = ASN1::map($key, ASN1\Maps\RSAPrivateKey::MAP);
        $this->assertTrue($key['publicExponent']->equals(new BigInteger(37)), "Failed asserting that public exponent ($key[publicExponent]) equals 37");
        RSA::setExponent(65537); // restore default value
        RSA::forceEngine();
    }

    public function testGetFormat(): void
    {
        $this->expectNotToPerformAssertions();
        $key = RSA::createKey(512);
        try {
            $key->getLoadedFormat();
            $this->fail('Generated keys should not have a loaded format');
        } catch (NoKeyLoadedException) {
        }
        try {
            $key->getPublicKey()->getLoadedFormat();
            $this->fail('The public keys of generated keys should not have a loaded format');
        } catch (NoKeyLoadedException) {
        }
    }
}
