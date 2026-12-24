<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2019-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Crypt\AES;
use phpseclib4\Crypt\DH;
use phpseclib4\Crypt\DH\Parameters;
use phpseclib4\Crypt\DH\PrivateKey;
use phpseclib4\Crypt\DH\PublicKey;
use phpseclib4\Crypt\EC;
use phpseclib4\Exception\BadConfigurationException;
use phpseclib4\Exception\NoKeyLoadedException;
use phpseclib4\Exception\ResourceLimitException;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Math\BigInteger;
use phpseclib4\Tests\PhpseclibTestCase;

use function base64_encode;
use function bin2hex;
use function chunk_split;
use function hex2bin;
use function pack;
use function sprintf;
use function str_repeat;
use function str_replace;
use function strlen;
use function substr;
use function trim;

final class DHTest extends PhpseclibTestCase
{
    public function testParametersWithString(): void
    {
        $a = DH::createParameters('diffie-hellman-group1-sha1');
        $a = str_replace("\r\n", "\n", trim($a->__toString()));
        $b = str_replace("\r\n", "\n", '-----BEGIN DH PARAMETERS-----
MIGHAoGBAP//////////yQ/aoiFowjTExmKLgNwc0SkCTgiKZ8x0Agu+pjsTmyJR
Sgh5jjQE3e+VGbPNOkMbMCsKbfJfFDdP4TVtbVHCReSFtXZiXn7G9ExC6aY37WsL
/1y29Aa37e44a/taiZ+lrp8kEXxLH+ZJKGZR7OZTgf//////////AgEC
-----END DH PARAMETERS-----');
        $this->assertSame($b, "$a");
    }

    public function testParametersWithInteger(): void
    {
        $a = DH::createParameters(512);
        // @phpstan-ignore method.alreadyNarrowedType (Keep DH serialization coverage.)
        $this->assertIsString("$a");
    }

    public function testParametersWithBigIntegers(): void
    {
        $prime = 'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
                 '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
                 '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
                 'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF';
        $prime = new BigInteger($prime, 16);
        $base = new BigInteger(2);
        $a = DH::createParameters($prime, $base);
        $a = str_replace("\r\n", "\n", trim($a->__toString()));
        $b = str_replace("\r\n", "\n", '-----BEGIN DH PARAMETERS-----
MIGHAoGBAP//////////yQ/aoiFowjTExmKLgNwc0SkCTgiKZ8x0Agu+pjsTmyJR
Sgh5jjQE3e+VGbPNOkMbMCsKbfJfFDdP4TVtbVHCReSFtXZiXn7G9ExC6aY37WsL
/1y29Aa37e44a/taiZ+lrp8kEXxLH+ZJKGZR7OZTgf//////////AgEC
-----END DH PARAMETERS-----');
        $this->assertSame($b, "$a");
    }

    public function testCreateKey(): void
    {
        $param = DH::createParameters('diffie-hellman-group1-sha1');
        $key = DH::createKey($param);
        // @phpstan-ignore method.alreadyNarrowedType (Keep private-key serialization coverage.)
        $this->assertIsString("$key");
        // @phpstan-ignore method.alreadyNarrowedType (Keep public-key serialization coverage.)
        $this->assertIsString((string) $key->getPublicKey());
    }

    public function testLoadPrivate(): void
    {
        $a = DH::load('-----BEGIN PRIVATE KEY-----
MIIBIgIBADCBlQYJKoZIhvcNAQMBMIGHAoGBAP//////////yQ/aoiFowjTExmKL
gNwc0SkCTgiKZ8x0Agu+pjsTmyJRSgh5jjQE3e+VGbPNOkMbMCsKbfJfFDdP4TVt
bVHCReSFtXZiXn7G9ExC6aY37WsL/1y29Aa37e44a/taiZ+lrp8kEXxLH+ZJKGZR
7OZTgf//////////AgECBIGEAoGBALJhtp0aNlkpKTcY1qj519XB8CPc7aZii0xV
bbb/3R93sweVmk2PlkSqxc2kdcofhL8Ev0DJKxB40Ipdqja71VoBbDZ2nMzS0J6s
b6R8Z19Xazc0wq+p/wqalmnuCMBUBuuQ8aNNaW8FGwFwAI3I6CuQSsKObVDJO25m
eKDXQq5i
-----END PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $a);
    }

    public function testLoadPublic(): void
    {
        $a = DH::load('-----BEGIN PUBLIC KEY-----
MIIBHzCBlQYJKoZIhvcNAQMBMIGHAoGBAP//////////yQ/aoiFowjTExmKLgNwc
0SkCTgiKZ8x0Agu+pjsTmyJRSgh5jjQE3e+VGbPNOkMbMCsKbfJfFDdP4TVtbVHC
ReSFtXZiXn7G9ExC6aY37WsL/1y29Aa37e44a/taiZ+lrp8kEXxLH+ZJKGZR7OZT
gf//////////AgECA4GEAAKBgCsa1YmlaQIvbOuIi/6DKr7jsdMcv50u/Opemca5
i2REGZNPWmF3SRPrtq/4urrDRU0F2eQks7qnTkrauPK1/UvE1gwbqWrWgBko+6L+
Q3ADAIcv9LEmTBnSAOsCs1K9ExAmSv/T2/4+9dW28UYb+p/uV477d1wf+nCWS6VU
/gTm
-----END PUBLIC KEY-----');
        $this->assertInstanceOf(PublicKey::class, $a);
    }

    public function testLoadParameters(): void
    {
        $a = DH::load('-----BEGIN DH PARAMETERS-----
MIGHAoGBAP//////////yQ/aoiFowjTExmKLgNwc0SkCTgiKZ8x0Agu+pjsTmyJR
Sgh5jjQE3e+VGbPNOkMbMCsKbfJfFDdP4TVtbVHCReSFtXZiXn7G9ExC6aY37WsL
/1y29Aa37e44a/taiZ+lrp8kEXxLH+ZJKGZR7OZTgf//////////AgEC
-----END DH PARAMETERS-----');
        $this->assertInstanceOf(Parameters::class, $a);
    }

    public function testComputeSecretWithPublicKey(): void
    {
        $ourPriv = DH::load('-----BEGIN PRIVATE KEY-----
MIIBIgIBADCBlQYJKoZIhvcNAQMBMIGHAoGBAP//////////yQ/aoiFowjTExmKL
gNwc0SkCTgiKZ8x0Agu+pjsTmyJRSgh5jjQE3e+VGbPNOkMbMCsKbfJfFDdP4TVt
bVHCReSFtXZiXn7G9ExC6aY37WsL/1y29Aa37e44a/taiZ+lrp8kEXxLH+ZJKGZR
7OZTgf//////////AgECBIGEAoGBALJhtp0aNlkpKTcY1qj519XB8CPc7aZii0xV
bbb/3R93sweVmk2PlkSqxc2kdcofhL8Ev0DJKxB40Ipdqja71VoBbDZ2nMzS0J6s
b6R8Z19Xazc0wq+p/wqalmnuCMBUBuuQ8aNNaW8FGwFwAI3I6CuQSsKObVDJO25m
eKDXQq5i
-----END PRIVATE KEY-----');
        $theirPub = DH::load('-----BEGIN PUBLIC KEY-----
MIIBHzCBlQYJKoZIhvcNAQMBMIGHAoGBAP//////////yQ/aoiFowjTExmKLgNwc
0SkCTgiKZ8x0Agu+pjsTmyJRSgh5jjQE3e+VGbPNOkMbMCsKbfJfFDdP4TVtbVHC
ReSFtXZiXn7G9ExC6aY37WsL/1y29Aa37e44a/taiZ+lrp8kEXxLH+ZJKGZR7OZT
gf//////////AgECA4GEAAKBgCsa1YmlaQIvbOuIi/6DKr7jsdMcv50u/Opemca5
i2REGZNPWmF3SRPrtq/4urrDRU0F2eQks7qnTkrauPK1/UvE1gwbqWrWgBko+6L+
Q3ADAIcv9LEmTBnSAOsCs1K9ExAmSv/T2/4+9dW28UYb+p/uV477d1wf+nCWS6VU
/gTm
-----END PUBLIC KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $ourPriv);
        $this->assertInstanceOf(PublicKey::class, $theirPub);
        $secret = DH::computeSecret($ourPriv, $theirPub);
        // openssl pkeyutl -derive gets the same value from these keys
        $this->assertSame(
            'ea5858c0788ee1c3e4b664997cde98b3ca9fd7b1a1dfd598c17f834207f06193' .
            'a807b8680c28576a7de601bc38e72b9547fcb9f0ffe0dab8aad6962153d25f09' .
            '72d29ae23785afdc1634337412efcbe1b571fc0578fcbcab471c9dd3b85664cd' .
            '59d484eca6266ee919e8262347e912e03e7a8e6093cc242424f5f11e14a4be8e',
            (new BigInteger($secret, 256))->toHex()
        );
    }

    public function testComputeSecret(): void
    {
        // Ed25519 isn't normally used for DH (that honor goes to Curve25519) but that's not to say it can't
        // be used
        $curves = ['nistp256', 'curve25519', 'Ed25519'];
        $engines = ['libsodium', 'OpenSSL', 'PHP'];
        foreach ($curves as $curve) {
            foreach ($engines as $engine) {
                try {
                    EC::forceEngine($engine);
                    $ourPriv = EC::createKey($curve);
                    $theirPub = EC::createKey($curve)->getPublicKey();
                    $this->assertIsString(DH::computeSecret($ourPriv, $theirPub));
                } catch (BadConfigurationException) {
                }
            }
        }
        EC::forceEngine();
    }

    public function testEphemeralECDH(): void
    {
        // an RSA like hybrid cryptosystem can be done with ephemeral key ECDH

        $plaintext = 'hello, world!';

        $ourEphemeralPrivate = EC::createKey('Curve25519');
        $ourEphemeralPublic = $ourEphemeralPrivate->getPublicKey();

        $theirPrivate = EC::createKey('Curve25519');
        $theirPublic = $theirPrivate->getPublicKey();

        $key = DH::computeSecret($ourEphemeralPrivate, $theirPublic);

        $aes = new AES('ctr');
        $aes->setKey(substr($key, 0, 16));
        $aes->setIV(substr($key, 16, 16));

        $encrypted =
            $ourEphemeralPublic->toString('MontgomeryPublic') .
            $aes->encrypt($plaintext);

        $theirPublic = substr($encrypted, 0, 32);
        $theirPublic = EC::loadFormat('MontgomeryPublic', $theirPublic);

        $ourPrivate = $theirPrivate;

        $this->assertInstanceOf(EC\PublicKey::class, $theirPublic);

        $key = DH::computeSecret($ourPrivate, $theirPublic);

        $aes = new AES('ctr');
        $aes->setKey(substr($key, 0, 16));
        $aes->setIV(substr($key, 16, 16));

        $this->assertSame($plaintext, $aes->decrypt(substr($encrypted, 32)));
    }

    public function testMultiPartyDH(): void
    {
        // in multi party (EC)DH everyone, for each public key, everyone (save for the public key owner) "applies"
        // their private key to it. they do so in series (as opposed to in parallel) and then everyone winds up
        // with the same shared secret

        $numParties = 4;

        $engines = ['libsodium', 'OpenSSL', 'PHP'];
        $curves = ['Curve25519', 'nistp256'];
        foreach ($engines as $engine) {
            foreach ($curves as $curve) {
                try {
                    // create private keys
                    $parties = [];
                    for ($i = 0; $i < $numParties; $i++) {
                        $parties[] = EC::createKey($curve);
                    }

                    // create shared secrets
                    $secrets = [];
                    for ($i = 0; $i < $numParties; $i++) {
                        $secrets[$i] = $parties[$i]->getPublicKey();
                        for ($j = 0; $j < $numParties; $j++) {
                            if ($i === $j) {
                                continue;
                            }
                            $secrets[$i] = DH::computeSecret($parties[$j], $secrets[$i]);
                        }
                    }

                    for ($i = 1; $i < $numParties; $i++) {
                        $this->assertSame($secrets[0], $secrets[$i]);
                    }
                } catch (BadConfigurationException) {
                }
            }
        }
    }

    public function testCurve25519(): void
    {
        // utilizing test vector from https://tools.ietf.org/html/rfc7748#section-6.1

        $alicePrivate = EC::loadFormat('MontgomeryPrivate', pack('H*', '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'));
        $this->assertInstanceOf(EC\PrivateKey::class, $alicePrivate);
        $bobPrivate = EC::loadFormat('MontgomeryPrivate', pack('H*', '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'));
        $this->assertInstanceOf(EC\PrivateKey::class, $bobPrivate);

        $alicePublic = $alicePrivate->getPublicKey();
        $bobPublic = $bobPrivate->getPublicKey();

        $this->assertSame(
            '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
            bin2hex($alicePublic->toString('MontgomeryPublic'))
        );

        $this->assertSame(
            'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
            bin2hex($bobPublic->toString('MontgomeryPublic'))
        );

        $expected = pack('H*', '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');

        $this->assertSame($expected, DH::computeSecret($alicePrivate, $bobPublic));
        $this->assertSame($expected, DH::computeSecret($bobPrivate, $alicePublic));
    }

    public function testCurve448(): void
    {
        // utilizing test vector from https://tools.ietf.org/html/rfc7748#section-6.2

        $alicePrivate = EC::loadFormat('MontgomeryPrivate', pack(
            'H*',
            '9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28d' .
            'd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b'
        ));
        $this->assertInstanceOf(EC\PrivateKey::class, $alicePrivate);
        $bobPrivate = EC::loadFormat('MontgomeryPrivate', pack(
            'H*',
            '1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d' .
            '6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d'
        ));
        $this->assertInstanceOf(EC\PrivateKey::class, $bobPrivate);

        $alicePublic = $alicePrivate->getPublicKey();
        $bobPublic = $bobPrivate->getPublicKey();

        $this->assertSame(
            '9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c' .
            '22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0',
            bin2hex($alicePublic->toString('MontgomeryPublic'))
        );

        $this->assertSame(
            '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b430' .
            '27d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609',
            bin2hex($bobPublic->toString('MontgomeryPublic'))
        );

        $expected = pack(
            'H*',
            '07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282b' .
            'b60c0b56fd2464c335543936521c24403085d59a449a5037514a879d'
        );

        $this->assertSame($expected, DH::computeSecret($alicePrivate, $bobPublic));
        $this->assertSame($expected, DH::computeSecret($bobPrivate, $alicePublic));
    }

    public function testLowOrderCurve25519(): void
    {
        $theirsArr = [
            '0000000000000000000000000000000000000000000000000000000000000000', // u=0 (order 2, v=0)
            '4c9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7', // order 8, curve (b) +p
        ];

        $ours = EC::createKey('Curve25519');
        foreach ($theirsArr as $theirs) {
            $theirs = EC::loadFormat('MontgomeryPublic', hex2bin($theirs));
            $this->assertInstanceOf(EC\PublicKey::class, $theirs);
            try {
                $secret = DH::computeSecret($ours, $theirs);
                $this->fail(sprintf(
                    'expected rejection; got %d-byte secret (%s)',
                    strlen($secret),
                    $secret === str_repeat("\0", 32) ? 'all zero' : bin2hex($secret)
                ));
            } catch (UnexpectedValueException) {
            }
        }
    }

    public function testInvalidPublicValue(): void
    {
        // see https://www.rfc-editor.org/rfc/rfc3526#section-3
        $prime = new BigInteger(
            'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
            '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
            '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
            'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' .
            '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' .
            '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' .
            'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' .
            '3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF',
            16
        );
        $one = new BigInteger(1);
        $ours = DH::createKey(DH::createParameters($prime, new BigInteger(2)));

        $theirsArr = [
            new BigInteger(0),
            $one,
            $prime->subtract($one),
            $prime,
            $prime->add($one),
            "\xFF", // -1
        ];

        foreach ($theirsArr as $theirs) {
            try {
                DH::computeSecret($ours, $theirs);
                $this->fail('UnexpectedValueException should have been thrown');
            } catch (UnexpectedValueException $e) {
                $this->assertSame('Invalid public DH value', $e->getMessage());
            }
        }

        $this->assertIsString(DH::computeSecret($ours, new BigInteger(2)));
    }

    public function testPrimeSizeLimit(): void
    {
        $prime = new BigInteger("\x80" . str_repeat("\0", 1248) . "\x01", 256); // 10000 bits
        // @phpstan-ignore method.alreadyNarrowedType (A 10000-bit prime must not trip the limit; without an assertion the expectException() below would also pass if it did.)
        $this->assertInstanceOf(Parameters::class, DH::createParameters($prime, new BigInteger(2)));

        $prime = new BigInteger("\x80" . str_repeat("\0", 1249) . "\x01", 256); // 10008 bits
        $this->expectException(ResourceLimitException::class);
        DH::createParameters($prime, new BigInteger(2));
    }

    public function testPrimeSizeLimitOnLoad(): void
    {
        $prime = new BigInteger("\x80" . str_repeat("\0", 1249) . "\x01", 256); // 10008 bits
        $p = $prime->toBytes(true);
        $body = "\x02\x82" . pack('n', strlen($p)) . $p . "\x02\x01\x02";
        $params = "-----BEGIN DH PARAMETERS-----\r\n" .
                  chunk_split(base64_encode("\x30\x82" . pack('n', strlen($body)) . $body), 64) .
                  "-----END DH PARAMETERS-----\r\n";

        $this->expectException(NoKeyLoadedException::class);
        DH::load($params);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function ecKeys(): array
    {
        $keys = [];
        foreach (['Curve25519', 'secp256r1'] as $curve) {
            $private = EC::createKey($curve);
            $keys["$curve private"] = [$private->toString('PKCS8')];
            $keys["$curve public"] = [$private->getPublicKey()->toString('PKCS8')];
        }
        return $keys;
    }

    /**
     * DH::load() used to try EC::load() first, which, with DH::load() returning static, could only end in a TypeError.
     * EC keys should be loaded with EC::load() or PublicKeyLoader::load() and can then be passed to DH::computeSecret()
     */
    #[DataProvider('ecKeys')]
    public function testLoadECKey(string $key): void
    {
        $this->expectException(NoKeyLoadedException::class);
        DH::load($key);
    }
}
