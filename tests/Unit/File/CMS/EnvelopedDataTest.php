<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\File\CMS;

use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Crypt\{DH, EC, Hash};
use phpseclib4\Crypt\Common\PublicKey;
use phpseclib4\Crypt\EC\PublicKey as ECPublicKey;
use phpseclib4\Crypt\RSA;
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\File\ASN1\{Element, Maps};
use phpseclib4\File\CMS;
use phpseclib4\File\CMS\EnvelopedData\KeyAgreeRecipient\EncryptedKey;
use phpseclib4\File\CMS\EnvelopedData\{KEKRecipient, KeyTransRecipient, PasswordRecipient};
use phpseclib4\File\X509;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\File\ASN1;
use phpseclib4\Math\BigInteger;
use phpseclib4\Tests\PhpseclibTestCase;

use function base64_decode;
use function hex2bin;
use function pack;
use function preg_match;
use function random_bytes;
use function str_repeat;

final class EnvelopedDataTest extends PhpseclibTestCase
{
    public function testPasswordDecrypt(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIHYBgkqhkiG9w0BBwOggcowgccCAQMxgYOjgYACAQCgGwYJKoZIhvcNAQUMMA4E
CBuhs+/xdgLeAgIIADAsBgsqhkiG9w0BCRADCTAdBglghkgBZQMEASoEEAYanfX/
7EvrAQFFnc0+EEgEMEeg4tDzHVLPTXAUjcSGYqLei/zHji3tvJ+hdZew3/K2XTS0
fE8HfBc01uw9GxuidTA8BgkqhkiG9w0BBwEwHQYJYIZIAWUDBAEqBBD3cN7fUkmZ
iq8UL3JxiWPigBC7AYnIQlC/X7rq8bcaeP9y
-----END
 CMS-----');
        // https://xkcd.com/936/
        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(PasswordRecipient::class, $recipient);
        $decrypted = $recipient->withPassword('correct horse battery staple')->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    public function testKeyDecrypt(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIGYBgkqhkiG9w0BBwOggYowgYcCAQIxRKJCAgEEMAYEBN6tvu8wCwYJYIZIAWUD
BAEFBCjqhj9+hBlqboSO9UybVUyjmeQ4eX8y/0x/s9JsdsWxTrrx1zNiFNzaMDwG
CSqGSIb3DQEHATAdBglghkgBZQMEASoEEA2rq3jrXhfcwE8Doq+lErqAEFqBE6fW
17lonTkG3xsJwzY=
-----END CMS-----');
        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(KEKRecipient::class, $recipient);
        $decrypted = $recipient->withKey(hex2bin('00112233445566778899AABBCCDDEEFF'))->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    public function testNewPassword(): void
    {
        $plaintext = 'zzz';
        $password = 'password';
        $cms = new CMS\EncryptedData($plaintext);
        $recipient = $cms->createNewRecipientFromPassword($password);
        $decrypted = $recipient->withPassword($password)->decrypt();
        $this->assertSame($plaintext, $decrypted);
        $cms = CMS::load("$cms");
        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(PasswordRecipient::class, $recipient);
        $decrypted = $recipient->withPassword($password)->decrypt();
        $this->assertSame($plaintext, $decrypted);
    }

    public function testNewKey(): void
    {
        $plaintext = 'zzz';
        $key = str_repeat('z', 16);
        $identifier = 'zzz';
        $cms = new CMS\EncryptedData('zzz');
        $recipient = $cms->createNewRecipientFromKeyWithIdentifier($key, $identifier);
        $decrypted = $recipient->withKey($key)->decrypt();
        $this->assertSame($plaintext, $decrypted);
        $cms = CMS::load("$cms");
        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(KEKRecipient::class, $recipient);
        $decrypted = $recipient->withKey($key)->decrypt();
        $this->assertSame($plaintext, $decrypted);
    }

    public function testOAEPNonDefaultDecrypt(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIIB5QYJKoZIhvcNAQcDoIIB1jCCAdICAQAxggGNMIIBiQIBADAxMBkxFzAVBgNV
BAoMDnBocHNlY2xpYiBkZW1vAhQUmW9WEnSW1a7eA4g8v5VmosxSWjBNBgkqhkiG
9w0BAQcwQKANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3DQEBCDALBglghkgBZQME
AgGiEzARBgkqhkiG9w0BAQkEBN6tvu8EggEAsghgvuVW4O2ydVFNTiHSU1yvmy3N
kwVsm7ky+h8cAP3wdhj5/ma8zZGW7smQiZqB+shbRJxGoMdTYC4suoQtLw5zDYrh
vgyjzlTeuO83luhPajrxD3zJtsVfTDCXMBrHcrA4Qp3T4iw+6yTpO5aGURx5GOaJ
JVwT1UtE9zkckcqpdEZ5dE5n2IqaEpNb+vBSUtp3mywpSxbYUwUcu7GdZuNRak7U
d593XmMUapEDb22xPCAP0y4ascbTCI7ypnRVMCAeBwq1ooyUVpcKmPtumMwW8Dns
BFFqLF/dLsX5qL/L3yeHHe3uyc3V5MErsIx01yL4fitg00fpJbSprUyGijA8Bgkq
hkiG9w0BBwEwHQYJYIZIAWUDBAEqBBD7Rx2WY+sd2rOghpJ8JjgkgBB9XGoGYzbk
HZ5LFXx7/Cul
-----END CMS-----');
        $private = '-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDNuYD130WlsYxC
OekHh70j9TML61KIlV+sEunB573QkRkJwuZW36qRXF2Gm/PYU1n1vMXJxL3DxJc+
i0vMmp3/CYVhQ36WTAHN0otL2KZ8Ppcul2Icjzee0/ulc0+f8G8twbe7HIyAHcrH
V4af1yV4r4P07GMMiFLFcC3KRysfD+bukSw/AkViomLodeWNpxe1ipk6uyowv3zL
VWK31NZeYD099yACq2v2l6fbX/+TCnz1gPiNyFb27wx7HeLzwa27G8MMkwgCXUf4
oUmaq6qSc8tmF2jBx+i/n7rxJwfqVZjsZQ/CsABr7obn8eXJ0pRSwReAu6NsaQXZ
ntTqKCwZAgMBAAECggEAD2uMggwmm/aEoouABGN6nDu12XqIaNp2yF7GjL/tF2QO
MhAc1H2BZdHm5L8YdlTmalKoVKkIPFNRBDbMC126OAf4/8MKYFj5eE8EHT7zrl5s
AJRc80e84zfVJfVQY5b8Y7v1z0hNiRDdRoyF98HYT4UrE+xgDuwXoDBPY65qn1z0
ODRLGhixNjxMeYuMJ0c4iwRHzNuf0rgsxVqMF4YKCmX52ivnabcamK5I3uVRJ012
V0WuprDu5PK8DwZ4kAEFkZrAp5j0+2pamRTGAONNrCyJ08QyMr/4QesyrQh4o5oU
JbSarHkGUc7bdNBIfO7sa6HpUkZcmd3oXpJMac6nfQKBgQD8ZObTQdgXzFlVg8r4
/8LWrYgMGhacHrwSBYD396oZxhXKQc5DoDFYVaKr4azNLEPHlwg+D6f2p7XC5y0K
+luJYb5+87JYreQyxeqQxKf8LkL2YYysT2JohOzDMZy467gEr+pQ4wngsJ8xUSQT
wMz2HzGD8Wa5nneU/Z1I4eQWXwKBgQDQqeoZ+wELVbCZmsuZAfbQ2lC/sB/fZuge
YZk1v08VKljseMa3t2mlBRdMaYa5U4yEGcRiXcSklaqHujMMsEU2BIqKEVL1G7Qg
gGDryT92EPi0nzJnuumkv9xVG0mZtFnPPX/9RGITAdzYFOXmDZGy2B5jRocoS1ZE
w3pQCzughwKBgFOjxHKBwXCxgXE7SYoWh6TIwOrxwkheTwjR1hlWc4IzCImMISR7
855IUq4PDUq4voVn4Y1fdtPgY/WA0oZuzOLMB2req12D0rmYqNDsupZxZjNrxEhd
zkjAtA1DZaJKSyMSgN3pPx68qSSYtRHutH1jfO8ykk4023/+Q58hbIqVAoGAO4HZ
k2Mz3wmm/YdZvN8EhndcQ+50iH+OfuuSh/NxGDYlefrPoSEbbcZP6KjHlR6wmhPH
H85iABX2thJx8JJsioUtBUb/g4tNCV/TRCr2gDNC2i/0bgSuER/uNA8+JCl8209M
quvPlGAZnT4Iel0wSfK8Z897SBCEH8Qno6Awdw0CgYADee+vbUaR6RdTLYmsBPQ/
RXpiuPiHQ39YHiujaDk3BGw9igX1G3lHR0gQIG1sbsudt8FXFfdlWfT4MUVWGlBm
FndAlFnyh782RoE6ORRHxKgaO1qomK0ewReUTrO6mEt1SdbQDAHJX8XU2ro43Xl9
9zr18xnnbU90RsMHUYLBWg==
-----END PRIVATE KEY-----';
        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(RSA\PrivateKey::class, $private);
        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(KeyTransRecipient::class, $recipient);
        $decrypted = $recipient->withKey($private)->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    public function testOAEPDefaultDecrypt(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIIBpQYJKoZIhvcNAQcDoIIBljCCAZICAQAxggFNMIIBSQIBADAxMBkxFzAVBgNV
BAoMDnBocHNlY2xpYiBkZW1vAhQUmW9WEnSW1a7eA4g8v5VmosxSWjANBgkqhkiG
9w0BAQcwAASCAQBTV83CKlkadLT0VWW6R1zOmE3F0Ktt7jnpmElMSJqLwBrdK3ek
KJi8O0ZL1aEcgXjpXL/OwDzXL75ul6G7czJzhb8rSlQzAOEwRTmr4mcDbK18DAbi
pGIyO9GUZALW1PprAUnMr84YFcLMHHZz2AIUF//hkHF0DTMIKMLxXFPFJgqMs1p+
dmctufj2xnjf4xoMymZOjBeNjPS9wKwVE4i+eQM9ypvb/snNkQjChP2vkV3XnQYs
IVp6xHhboPdJUYCfl6N9TNBiOfe8plIzF9RHaK6nkpvQTo65sHkONmPlVgVRR2Y+
FVP+fgAkronEDy0Fvsf+SZowzDmkePUpOLm0MDwGCSqGSIb3DQEHATAdBglghkgB
ZQMEASoEENT+JKlPzTt9W5WAA3IfobuAEHMqwb2kybltmkkaG2LJi9c=
-----END CMS-----');
        $private = '-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDNuYD130WlsYxC
OekHh70j9TML61KIlV+sEunB573QkRkJwuZW36qRXF2Gm/PYU1n1vMXJxL3DxJc+
i0vMmp3/CYVhQ36WTAHN0otL2KZ8Ppcul2Icjzee0/ulc0+f8G8twbe7HIyAHcrH
V4af1yV4r4P07GMMiFLFcC3KRysfD+bukSw/AkViomLodeWNpxe1ipk6uyowv3zL
VWK31NZeYD099yACq2v2l6fbX/+TCnz1gPiNyFb27wx7HeLzwa27G8MMkwgCXUf4
oUmaq6qSc8tmF2jBx+i/n7rxJwfqVZjsZQ/CsABr7obn8eXJ0pRSwReAu6NsaQXZ
ntTqKCwZAgMBAAECggEAD2uMggwmm/aEoouABGN6nDu12XqIaNp2yF7GjL/tF2QO
MhAc1H2BZdHm5L8YdlTmalKoVKkIPFNRBDbMC126OAf4/8MKYFj5eE8EHT7zrl5s
AJRc80e84zfVJfVQY5b8Y7v1z0hNiRDdRoyF98HYT4UrE+xgDuwXoDBPY65qn1z0
ODRLGhixNjxMeYuMJ0c4iwRHzNuf0rgsxVqMF4YKCmX52ivnabcamK5I3uVRJ012
V0WuprDu5PK8DwZ4kAEFkZrAp5j0+2pamRTGAONNrCyJ08QyMr/4QesyrQh4o5oU
JbSarHkGUc7bdNBIfO7sa6HpUkZcmd3oXpJMac6nfQKBgQD8ZObTQdgXzFlVg8r4
/8LWrYgMGhacHrwSBYD396oZxhXKQc5DoDFYVaKr4azNLEPHlwg+D6f2p7XC5y0K
+luJYb5+87JYreQyxeqQxKf8LkL2YYysT2JohOzDMZy467gEr+pQ4wngsJ8xUSQT
wMz2HzGD8Wa5nneU/Z1I4eQWXwKBgQDQqeoZ+wELVbCZmsuZAfbQ2lC/sB/fZuge
YZk1v08VKljseMa3t2mlBRdMaYa5U4yEGcRiXcSklaqHujMMsEU2BIqKEVL1G7Qg
gGDryT92EPi0nzJnuumkv9xVG0mZtFnPPX/9RGITAdzYFOXmDZGy2B5jRocoS1ZE
w3pQCzughwKBgFOjxHKBwXCxgXE7SYoWh6TIwOrxwkheTwjR1hlWc4IzCImMISR7
855IUq4PDUq4voVn4Y1fdtPgY/WA0oZuzOLMB2req12D0rmYqNDsupZxZjNrxEhd
zkjAtA1DZaJKSyMSgN3pPx68qSSYtRHutH1jfO8ykk4023/+Q58hbIqVAoGAO4HZ
k2Mz3wmm/YdZvN8EhndcQ+50iH+OfuuSh/NxGDYlefrPoSEbbcZP6KjHlR6wmhPH
H85iABX2thJx8JJsioUtBUb/g4tNCV/TRCr2gDNC2i/0bgSuER/uNA8+JCl8209M
quvPlGAZnT4Iel0wSfK8Z897SBCEH8Qno6Awdw0CgYADee+vbUaR6RdTLYmsBPQ/
RXpiuPiHQ39YHiujaDk3BGw9igX1G3lHR0gQIG1sbsudt8FXFfdlWfT4MUVWGlBm
FndAlFnyh782RoE6ORRHxKgaO1qomK0ewReUTrO6mEt1SdbQDAHJX8XU2ro43Xl9
9zr18xnnbU90RsMHUYLBWg==
-----END PRIVATE KEY-----';
        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(RSA\PrivateKey::class, $private);
        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(KeyTransRecipient::class, $recipient);
        $decrypted = $recipient->withKey($private)->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    /**
     * The padding comes from the keyEncryptionAlgorithm and not the private key
     */
    public function testPKCS1KeyTransport(): void
    {
        $plaintext = 'hello, world!';

        $private = RSA::createKey(1024);
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->makeCA();
        $private->sign($x509);
        $x509 = X509::load("$x509");
        $x509->setPadding(RSA::ENCRYPTION_PKCS1);

        $cms = new CMS\EncryptedData($plaintext);
        $cms->createNewRecipientFromX509($x509);

        $recipient = CMS::load("$cms")->getRecipients()[0];
        $this->assertInstanceOf(KeyTransRecipient::class, $recipient);
        $this->assertSame('rsaEncryption', (string) $recipient['keyEncryptionAlgorithm']['algorithm']);
        $this->assertSame($plaintext, $recipient->withKey($private)->decrypt());
    }

    public function testECEncrypt(): void
    {
        $plaintext = 'hello, world!';

        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->makeCA();
        $private->sign($x509);

        $cms = new CMS\EncryptedData($plaintext);
        $cms->createNewRecipientFromX509($x509);

        $cms = CMS::load("$cms");
        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(EncryptedKey::class, $recipient);
        $decrypted = $recipient->withKey($private)->decrypt();
        $this->assertSame($plaintext, $decrypted);
    }

    /**
     * X509 accepts any PublicKey implementation but CMS only supports phpseclib's own EC public keys
     */
    public function testCustomECPublicKeyIsRejected(): void
    {
        // wraps a real key so that X509 can use it
        $custom = new class (EC::createKey('nistp256')->getPublicKey()) extends EC implements PublicKey {
            public function __construct(private readonly ECPublicKey $delegate)
            {
                parent::__construct();
            }

            public function verify(string $message, string|array $signature): bool
            {
                return $this->delegate->verify($message, $signature);
            }

            public function toString(string $type, array $options = []): string
            {
                return $this->delegate->toString($type, $options);
            }

            public function getFingerprint(string $algorithm): string
            {
                return $this->delegate->getFingerprint($algorithm);
            }

            protected static function onLoad(array $components): static
            {
                throw new \LogicException('unused');
            }
        };

        $cms = new CMS\EncryptedData('hello, world!');
        try {
            $cms->createNewRecipientFromX509(new X509($custom));
            $this->fail('A custom EC public key should not have been accepted');
        } catch (UnexpectedValueException $e) {
            $this->assertSame('Public key must be RSA or EC', $e->getMessage());
        }
        $this->assertCount(0, $cms->getRecipients());
    }

    public function testEncryptedKeyLateStaticLoadAndSerialization(): void
    {
        $encryptedKey = new class ([]) extends CMS\EnvelopedData\KeyAgreeRecipient\EncryptedKey {
        };
        $loaded = $encryptedKey::load([]);
        // @phpstan-ignore method.alreadyNarrowedType (load() must return the anonymous subclass.)
        $this->assertSame($encryptedKey::class, $loaded::class);

        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib test');
        $x509->makeCA();
        $private->sign($x509);

        $cms = new CMS\EncryptedData('serialized encrypted key');
        $cms->createNewRecipientFromX509($x509);
        $cms = CMS::load((string) $cms);
        $encryptedKey = $cms->getRecipients()[0];
        $this->assertInstanceOf(EncryptedKey::class, $encryptedKey);

        $this->assertSame(
            ASN1::encodeDER($encryptedKey->toArray(true), Maps\RecipientEncryptedKey::MAP),
            (string) $encryptedKey
        );
    }

    public function testKeyAgreementEncryptedKeyUnwraps3DES(): void
    {
        $plaintext = 'three-des-wrapped key agreement';
        $cek = str_repeat("\x42", 24);
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib test');
        $x509->makeCA();
        $private->sign($x509);

        $cms = new CMS\EncryptedData($plaintext, 'aes192-CBC-PAD', $cek);
        $cms->createNewRecipientFromX509($x509);
        $cms = CMS::load((string) $cms);
        $encryptedKey = $cms->getRecipients()[0];
        $this->assertInstanceOf(EncryptedKey::class, $encryptedKey);
        $recipient = $encryptedKey->recipient;

        $parameters = new Element(ASN1::encodeDER(
            ['algorithm' => 'id-alg-CMS3DESwrap'],
            Maps\AlgorithmIdentifier::MAP
        ));
        $recipient['keyEncryptionAlgorithm']['parameters'] = $parameters;

        $originatorKey = $recipient['originator']['originatorKey']->toArray(true);
        $spki = ASN1::map(
            ASN1::decodeBER($private->getPublicKey()->toString('PKCS8', ['binary' => true])),
            Maps\SubjectPublicKeyInfo::MAP
        );
        $originatorKey['algorithm']['parameters'] = $spki['algorithm']['parameters'];
        $public = EC::loadPublicKey(ASN1::encodeDER($originatorKey, Maps\OriginatorPublicKey::MAP));
        $this->assertInstanceOf(ECPublicKey::class, $public);
        $secret = DH::computeSecret($private, $public);

        preg_match('#DH-(sha\\d+)kdf-scheme$#', (string) $recipient['keyEncryptionAlgorithm']['algorithm'], $matches);
        $sharedInfo = ASN1::encodeDER([
            'keyInfo' => new Element($parameters->getEncoded()),
            'suppPubInfo' => pack('N', 24 << 3),
        ], Maps\ECCCMSSharedInfo::MAP);
        $kek = CMS\EncryptedData::ANSIX963KDF($secret, 24, $sharedInfo, new Hash($matches[1]));
        $encryptedKey['encryptedKey'] = CMS\EncryptedData::wrapDES($kek, $cek);

        $this->assertSame($plaintext, $encryptedKey->withKey($private)->decrypt());
    }

    public function testDecryptWithKeyID(): void
    {
        // decrypting a KeyAgreeRecipient EnvelopedData CMS that's using a key (as opposed to an X509 cert) as the OriginatorIdentifierOrKey
        $cms = CMS::load('-----BEGIN CMS-----
MIIBIwYJKoZIhvcNAQcDoIIBFDCCARACAQIxgcyhgckCAQOgUaFPMAkGByqGSM49
AgEDQgAE6NVhbds7w/2AG2xjrlVZ76NRK8yiwY2Us2u9K+JZyDqtnbTwD6cf1LiY
okjk6QSx2sDAvHMoxUNFrdXvjdsmQTAVBgYrgQQBDgEwCwYJYIZIAWUDBAEtMFow
WDAsMBQxEjAQBgNVBAoMCXBocHNlY2xpYgIUKRLDuszEs/BlBV+266/L36A+shAE
KPzUsswLatZSRaJzWLpp2jMcONZTtC3ErFhzjc8dH6J0iQxj+2fZq/8wPAYJKoZI
hvcNAQcBMB0GCWCGSAFlAwQBKgQQMzaRYqBVSsbhxPO4e4Y/foAQyXO01TcfsFc0
WgcC4jswvQ==
-----END CMS-----');
        $private = '-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKOdaai0zSMiTJr84
U7KyohVWB9EQknra0yo+2iSy/DWhRANCAAQ27Fn4fgxObbYz4NvIL46U62R8/yre
JXhYfxbdvEUY6P4PO+Y9EqdrGwb8gsZTWDF5Hldhcu1VO5ECp4WkLPN2
-----END PRIVATE KEY-----';

        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(EC\PrivateKey::class, $private);

        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(EncryptedKey::class, $recipient);
        $decrypted = $recipient->withKey($private)->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    public function testFindRecipientsByID(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIGYBgkqhkiG9w0BBwOggYowgYcCAQIxRKJCAgEEMAYEBN6tvu8wCwYJYIZIAWUD
BAEFBCjqhj9+hBlqboSO9UybVUyjmeQ4eX8y/0x/s9JsdsWxTrrx1zNiFNzaMDwG
CSqGSIb3DQEHATAdBglghkgBZQMEASoEEA2rq3jrXhfcwE8Doq+lErqAEFqBE6fW
17lonTkG3xsJwzY=
-----END CMS-----');
        $recipient = $cms->findRecipients("\xde\xad\xbe\xef")[0];
        $this->assertInstanceOf(KEKRecipient::class, $recipient);
        $decrypted = $recipient->withKey(hex2bin('00112233445566778899AABBCCDDEEFF'))->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);

        $recipient = $cms->findRecipient("\xde\xad\xbe\xef");
        $this->assertInstanceOf(KEKRecipient::class, $recipient);
        $decrypted = $recipient->withKey(hex2bin('00112233445566778899AABBCCDDEEFF'))->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    public function testFindKeyTransWithX509(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIIB5QYJKoZIhvcNAQcDoIIB1jCCAdICAQAxggGNMIIBiQIBADAxMBkxFzAVBgNV
BAoMDnBocHNlY2xpYiBkZW1vAhQUmW9WEnSW1a7eA4g8v5VmosxSWjBNBgkqhkiG
9w0BAQcwQKANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3DQEBCDALBglghkgBZQME
AgGiEzARBgkqhkiG9w0BAQkEBN6tvu8EggEAsghgvuVW4O2ydVFNTiHSU1yvmy3N
kwVsm7ky+h8cAP3wdhj5/ma8zZGW7smQiZqB+shbRJxGoMdTYC4suoQtLw5zDYrh
vgyjzlTeuO83luhPajrxD3zJtsVfTDCXMBrHcrA4Qp3T4iw+6yTpO5aGURx5GOaJ
JVwT1UtE9zkckcqpdEZ5dE5n2IqaEpNb+vBSUtp3mywpSxbYUwUcu7GdZuNRak7U
d593XmMUapEDb22xPCAP0y4ascbTCI7ypnRVMCAeBwq1ooyUVpcKmPtumMwW8Dns
BFFqLF/dLsX5qL/L3yeHHe3uyc3V5MErsIx01yL4fitg00fpJbSprUyGijA8Bgkq
hkiG9w0BBwEwHQYJYIZIAWUDBAEqBBD7Rx2WY+sd2rOghpJ8JjgkgBB9XGoGYzbk
HZ5LFXx7/Cul
-----END CMS-----');
        $private = '-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDNuYD130WlsYxC
OekHh70j9TML61KIlV+sEunB573QkRkJwuZW36qRXF2Gm/PYU1n1vMXJxL3DxJc+
i0vMmp3/CYVhQ36WTAHN0otL2KZ8Ppcul2Icjzee0/ulc0+f8G8twbe7HIyAHcrH
V4af1yV4r4P07GMMiFLFcC3KRysfD+bukSw/AkViomLodeWNpxe1ipk6uyowv3zL
VWK31NZeYD099yACq2v2l6fbX/+TCnz1gPiNyFb27wx7HeLzwa27G8MMkwgCXUf4
oUmaq6qSc8tmF2jBx+i/n7rxJwfqVZjsZQ/CsABr7obn8eXJ0pRSwReAu6NsaQXZ
ntTqKCwZAgMBAAECggEAD2uMggwmm/aEoouABGN6nDu12XqIaNp2yF7GjL/tF2QO
MhAc1H2BZdHm5L8YdlTmalKoVKkIPFNRBDbMC126OAf4/8MKYFj5eE8EHT7zrl5s
AJRc80e84zfVJfVQY5b8Y7v1z0hNiRDdRoyF98HYT4UrE+xgDuwXoDBPY65qn1z0
ODRLGhixNjxMeYuMJ0c4iwRHzNuf0rgsxVqMF4YKCmX52ivnabcamK5I3uVRJ012
V0WuprDu5PK8DwZ4kAEFkZrAp5j0+2pamRTGAONNrCyJ08QyMr/4QesyrQh4o5oU
JbSarHkGUc7bdNBIfO7sa6HpUkZcmd3oXpJMac6nfQKBgQD8ZObTQdgXzFlVg8r4
/8LWrYgMGhacHrwSBYD396oZxhXKQc5DoDFYVaKr4azNLEPHlwg+D6f2p7XC5y0K
+luJYb5+87JYreQyxeqQxKf8LkL2YYysT2JohOzDMZy467gEr+pQ4wngsJ8xUSQT
wMz2HzGD8Wa5nneU/Z1I4eQWXwKBgQDQqeoZ+wELVbCZmsuZAfbQ2lC/sB/fZuge
YZk1v08VKljseMa3t2mlBRdMaYa5U4yEGcRiXcSklaqHujMMsEU2BIqKEVL1G7Qg
gGDryT92EPi0nzJnuumkv9xVG0mZtFnPPX/9RGITAdzYFOXmDZGy2B5jRocoS1ZE
w3pQCzughwKBgFOjxHKBwXCxgXE7SYoWh6TIwOrxwkheTwjR1hlWc4IzCImMISR7
855IUq4PDUq4voVn4Y1fdtPgY/WA0oZuzOLMB2req12D0rmYqNDsupZxZjNrxEhd
zkjAtA1DZaJKSyMSgN3pPx68qSSYtRHutH1jfO8ykk4023/+Q58hbIqVAoGAO4HZ
k2Mz3wmm/YdZvN8EhndcQ+50iH+OfuuSh/NxGDYlefrPoSEbbcZP6KjHlR6wmhPH
H85iABX2thJx8JJsioUtBUb/g4tNCV/TRCr2gDNC2i/0bgSuER/uNA8+JCl8209M
quvPlGAZnT4Iel0wSfK8Z897SBCEH8Qno6Awdw0CgYADee+vbUaR6RdTLYmsBPQ/
RXpiuPiHQ39YHiujaDk3BGw9igX1G3lHR0gQIG1sbsudt8FXFfdlWfT4MUVWGlBm
FndAlFnyh782RoE6ORRHxKgaO1qomK0ewReUTrO6mEt1SdbQDAHJX8XU2ro43Xl9
9zr18xnnbU90RsMHUYLBWg==
-----END PRIVATE KEY-----';

        $x509 = new X509();
        $x509->setDN($cms->getRecipients()[0]['rid']['issuerAndSerialNumber']['issuer']->toArray());
        $x509->setSerialNumber($cms->getRecipients()[0]['rid']['issuerAndSerialNumber']['serialNumber']);
        $x509->setExtension('id-ce-keyUsage', ['keyEncipherment']);

        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(RSA\PrivateKey::class, $private);
        $recipient = $cms->findRecipients($x509)[0];
        $this->assertInstanceOf(KeyTransRecipient::class, $recipient);
        $decrypted = $recipient->withKey($private)->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    #[Group('github2605')]
    public function testFindKeyTransWithSubjectKeyID(): void
    {
        $private = RSA::createKey(1024);
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->setSubjectKeyIdentifier('zzz');
        $x509->setExtension('id-ce-keyUsage', ['keyEncipherment']);
        $private->sign($x509);

        $cms = new CMS\EncryptedData('hello, world!');
        $cms->createNewRecipientFromX509($x509, CMS::KEY_ID);

        $cms = CMS::load("$cms");
        $this->assertInstanceOf(CMS\EncryptedData::class, $cms);
        $recipient = $cms->findRecipient($x509);
        $this->assertInstanceOf(KeyTransRecipient::class, $recipient);
        $this->assertSame('hello, world!', $recipient->withKey($private)->decrypt());

        $x509->setSubjectKeyIdentifier('yyy');
        $this->assertNull($cms->findRecipient($x509));
    }

    public function testFindKeyAgreementWithX509(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIIBIwYJKoZIhvcNAQcDoIIBFDCCARACAQIxgcyhgckCAQOgUaFPMAkGByqGSM49
AgEDQgAE6NVhbds7w/2AG2xjrlVZ76NRK8yiwY2Us2u9K+JZyDqtnbTwD6cf1LiY
okjk6QSx2sDAvHMoxUNFrdXvjdsmQTAVBgYrgQQBDgEwCwYJYIZIAWUDBAEtMFow
WDAsMBQxEjAQBgNVBAoMCXBocHNlY2xpYgIUKRLDuszEs/BlBV+266/L36A+shAE
KPzUsswLatZSRaJzWLpp2jMcONZTtC3ErFhzjc8dH6J0iQxj+2fZq/8wPAYJKoZI
hvcNAQcBMB0GCWCGSAFlAwQBKgQQMzaRYqBVSsbhxPO4e4Y/foAQyXO01TcfsFc0
WgcC4jswvQ==
-----END CMS-----');
        $private = '-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKOdaai0zSMiTJr84
U7KyohVWB9EQknra0yo+2iSy/DWhRANCAAQ27Fn4fgxObbYz4NvIL46U62R8/yre
JXhYfxbdvEUY6P4PO+Y9EqdrGwb8gsZTWDF5Hldhcu1VO5ECp4WkLPN2
-----END PRIVATE KEY-----';

        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(EC\PrivateKey::class, $private);

        $x509 = new X509();
        $x509->setDN($cms->getRecipients()[0]['rid']['issuerAndSerialNumber']['issuer']->toArray());
        $x509->setSerialNumber($cms->getRecipients()[0]['rid']['issuerAndSerialNumber']['serialNumber']);
        $x509->setExtension('id-ce-keyUsage', ['keyAgreement']);

        $recipient = $cms->findRecipients($x509)[0];
        $this->assertInstanceOf(EncryptedKey::class, $recipient);
        $decrypted = $recipient->withKey($private)->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    public function testDecryptWithKey(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIGYBgkqhkiG9w0BBwOggYowgYcCAQIxRKJCAgEEMAYEBN6tvu8wCwYJYIZIAWUD
BAEFBCjqhj9+hBlqboSO9UybVUyjmeQ4eX8y/0x/s9JsdsWxTrrx1zNiFNzaMDwG
CSqGSIb3DQEHATAdBglghkgBZQMEASoEEA2rq3jrXhfcwE8Doq+lErqAEFqBE6fW
17lonTkG3xsJwzY=
-----END CMS-----');
        $decrypted = $cms->deriveFromKey(hex2bin('00112233445566778899AABBCCDDEEFF'))->decrypt();
        $this->assertSame("hello, world!\n", $decrypted);
    }

    public function testCertAddition(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIIB5QYJKoZIhvcNAQcDoIIB1jCCAdICAQAxggGNMIIBiQIBADAxMBkxFzAVBgNV
BAoMDnBocHNlY2xpYiBkZW1vAhQUmW9WEnSW1a7eA4g8v5VmosxSWjBNBgkqhkiG
9w0BAQcwQKANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3DQEBCDALBglghkgBZQME
AgGiEzARBgkqhkiG9w0BAQkEBN6tvu8EggEAsghgvuVW4O2ydVFNTiHSU1yvmy3N
kwVsm7ky+h8cAP3wdhj5/ma8zZGW7smQiZqB+shbRJxGoMdTYC4suoQtLw5zDYrh
vgyjzlTeuO83luhPajrxD3zJtsVfTDCXMBrHcrA4Qp3T4iw+6yTpO5aGURx5GOaJ
JVwT1UtE9zkckcqpdEZ5dE5n2IqaEpNb+vBSUtp3mywpSxbYUwUcu7GdZuNRak7U
d593XmMUapEDb22xPCAP0y4ascbTCI7ypnRVMCAeBwq1ooyUVpcKmPtumMwW8Dns
BFFqLF/dLsX5qL/L3yeHHe3uyc3V5MErsIx01yL4fitg00fpJbSprUyGijA8Bgkq
hkiG9w0BBwEwHQYJYIZIAWUDBAEqBBD7Rx2WY+sd2rOghpJ8JjgkgBB9XGoGYzbk
HZ5LFXx7/Cul
-----END CMS-----');

        $x509 = new X509();
        $x509->setDN($cms->getRecipients()[0]['rid']['issuerAndSerialNumber']['issuer']->toArray());
        $x509->setSerialNumber($cms->getRecipients()[0]['rid']['issuerAndSerialNumber']['serialNumber']);
        $x509->setExtension('id-ce-keyUsage', ['keyEncipherment']);

        $cms->addCertificate($x509);

        $cms = CMS::load("$cms");
        $this->assertSame("$x509", (string) $cms->getCertificates()[0]);

        // changing the certificate changes the CMS it's in
        $cms->getCertificates()[0]['tbsCertificate']['serialNumber'] = new BigInteger(12345);
        $cms = CMS::load("$cms");
        $this->assertSame('12345', (string) $cms->getCertificates()[0]['tbsCertificate']['serialNumber']);
    }

    public function testMultiRecipients(): void
    {
        $plaintext = 'hello, world!';

        $ec = EC::createKey('nistp256');
        $x509 = new X509($ec->getPublicKey());
        $ec->sign($x509);

        $rsa = RSA::createKey(2048)->withPassword('dummy');
        RSA\Formats\Keys\PKCS8::setIterationCount(1024);
        $x509a = new X509($rsa->getPublicKey());
        $rsa->sign($x509a);

        // default is 2048
        CMS\EnvelopedData\Recipient::setIterationCount(1024);
        CMS\EnvelopedData\KeyAgreeRecipient\EncryptedKey::setIterationCount(4096);

        $key = random_bytes(16);
        $cms = new CMS\EncryptedData($plaintext, key: $key);
        $cms->createNewRecipientFromPassword('password');
        $cms->createNewRecipientFromKeyWithIdentifier(str_repeat('x', 16), 'zzz');
        $cms->createNewRecipientFromX509($x509a);
        $cms->createNewRecipientFromX509($x509);
        $cms = CMS::load("$cms");
        $this->assertSame($plaintext, $cms->deriveFromKey($ec)->decrypt());
        $this->assertSame($plaintext, $cms->deriveFromKey(str_repeat('x', 16))->decrypt());
        $this->assertSame($plaintext, $cms->deriveFromKey($rsa)->decrypt());
        $this->assertSame($plaintext, $cms->deriveFromPassword('password')->decrypt());
        $this->assertSame($plaintext, $cms->withKey($key)->decrypt());

        RSA\Formats\Keys\PKCS8::setIterationCount(2048);
        CMS\EnvelopedData\Recipient::setIterationCount(2048);
        CMS\EnvelopedData\KeyAgreeRecipient\EncryptedKey::setIterationCount(2048);
    }

    /**
     * A recipient's algorithm identifiers may leave out their (OPTIONAL) parameters;
     * mapInAlgoParams() called getEncoded() on the empty array that took their place
     */
    public function testPasswordRecipientAlgorithmWithoutParameters(): void
    {
        $cms = CMS::load(base64_decode(
            'MIGsBgkqhkiG9w0BBwOggZ4wgZsCAQMxOqM4AgEAoAsGCSqGSIb3DQEFDDAiBgsqhkiG9w0BCRAD'
            . 'CTATBglghkgBZQMEAQQEBti0nXeM1AQCAAAwWgYJKoZIhvcNAQcBBglghkgBZQMEAQIEEB29yO3e'
            . 'kKaxge92mG+4iwiAMLGrSI50gVKTBdtDsWRw7TDMtUAKZk62PEHFF88AMlAGm4XyIFo0LD8mAZtS'
            . 'ohXPcQ=='
        ), ASN1::FORMAT_DER);
        $this->expectException(UnexpectedValueException::class);
        $cms->toArray(true);
    }

    public function testKeyTransRecipientAlgorithmWithoutParameters(): void
    {
        $cms = CMS::load(base64_decode(
            'MIIByAYJKoZIhvcNAQcDoIIBuTCCAbUCAQAxgfQwgfECAQAwXDBEMQswCQYDVQQGEwJVSzEWMBQG'
            . 'A1UECgwNT3BlblNTTCBHcm91cDEdMBsGA1UEAwwUVGVzdCBTL01JTUUgUlNBIFJvb3QCFDN9QZlN'
            . 'zevC2LlxAV8nracY+lWgMAsGCSqGSIb3DQEBAQSBgJ2oCTB8gLNOVTXB5Nx4CJbEefghje6KdVDb'
            . 'BXPxYhSOYga7T6ifv5HlTKsQQD7H4pdgEOujsWN8QGffuwrzLUY4pejS/egcidwGm99Za1kClM1J'
            . '5zkfJUAICowwG26SUj/FAt5mptPfwxjs+ZtkRuq8r7F657FkHDzcMtQ6TBj5MIUAAAAAtAYJKoZI'
            . 'hvcNAQcBMBQGCCqGSIb3DQMHBAgbDE1zX6n5c4CBkORdfp68YeDYIyqzJqlPVv4gZ6hHPh50wTXu'
            . 'GefcbUhBGOFD5cXK3NwinCy2sbp7rDtL7YTae4SKsvaiE31rHQNnHQv2y0jOhZ8//90g8ykpgVup'
            . 'cy9ma1ObxSLfYbQfvtN4ymUOSDOKAT7Dmw+H5u0rR4sgHkvInUxHvHrJ8LEax0fV8YthuTQYDrov'
            . '43dtXQ=='
        ), ASN1::FORMAT_DER);
        $recipient = $cms->toArray(true)['content']['recipientInfos'][0]['ktri'];
        $this->assertSame(['algorithm' => 'rsaEncryption'], $recipient['keyEncryptionAlgorithm']);
    }

    #[Group('github2289')]
    public function testOAEPWithSHA512tAndSHA3(): void
    {
        $plaintext = 'hello, world!';

        // the certificate's RSASSA-PSS key carries the hashes over to the recipient
        $private = RSA::createKey(1024)
            ->withHash('sha512/256')
            ->withMGFHash('sha3/256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->makeCA();
        $private->sign($x509);

        $cms = new CMS\EncryptedData($plaintext);
        $cms->createNewRecipientFromX509($x509);

        $cms = CMS::load("$cms");
        $recipient = $cms->getRecipients()[0];
        $this->assertInstanceOf(KeyTransRecipient::class, $recipient);
        $decrypted = $recipient->withKey($private)->decrypt();
        $this->assertSame($plaintext, $decrypted);
    }
}
