<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\EC;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\BaseCurves\Binary;
use phpseclib4\Crypt\EC\BaseCurves\Prime;
use phpseclib4\Crypt\EC\Curves\secp256r1;
use phpseclib4\Crypt\EC\Curves\secp384r1;
use phpseclib4\Crypt\EC\Curves\sect163r2;
use phpseclib4\Crypt\EC\Formats\Keys\OpenSSH;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS1;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS8;
use phpseclib4\Crypt\EC\Formats\Keys\PuTTY;
use phpseclib4\Crypt\EC\Formats\Keys\XML;
use phpseclib4\Crypt\EC\PrivateKey;
use phpseclib4\Crypt\EC\PublicKey;
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\Exception\BadConfigurationException;
use phpseclib4\Exception\ResourceLimitException;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Exception\NoKeyLoadedException;
use phpseclib4\Exception\InvalidArgumentException;
use phpseclib4\Exception\PasswordNeededException;
use phpseclib4\Exception\UnsupportedCurveException;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Maps\ECParameters;
use phpseclib4\Math\BigInteger;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_keys;
use function base64_decode;
use function base64_encode;
use function chr;
use function function_exists;
use function hex2bin;
use function microtime;
use function ord;
use function pack;
use function preg_replace;
use function sodium_crypto_sign_keypair;
use function sodium_crypto_sign_publickey;
use function sodium_crypto_sign_secretkey;
use function sprintf;
use function str_repeat;
use function str_replace;
use function strlen;
use function substr;
use function substr_replace;

final class KeyTest extends PhpseclibTestCase
{
    public function tearDown(): void
    {
        // the formats' settings are static, so they would carry over into later tests
        PKCS1::useNamedCurve();
        PKCS8::useNamedCurve();
        PKCS1::setImplicitCurve(null);
        OpenSSH::setComment('phpseclib-generated-key');
        PuTTY::setComment('phpseclib-generated-key');
        XML::disableRFC4050Syntax();
        parent::tearDown();
    }

    public function testBinaryPKCS1PrivateParameters(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN EC PARAMETERS-----
BgUrgQQAIg==
-----END EC PARAMETERS-----
-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDBPoZHEeuf9UjjhevAbGxWwsmmWw34vkxJwtZ0AknmSUAHo0OAowJSQ
Stf/0U65RhWgBwYFK4EEACKhZANiAASVZJGIs6m/TZhbFoTwBtpvU1JcyixD2YI3
5YnoIx/6Q1oqJg1vrrmUoXaeEpaO6JH8RgItTl9lYMdmOk5309WJka6tI1QAAK3+
Jq9z4moG4whp3JsuiBQG9wnaHVrQPA4=
-----END EC PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('secp384r1', $key->getCurve());
    }

    public function testPKCS1PrivateParametersLongDashes(): void
    {
        // a regex used to take quadratic time with this
        $key = "-----BEGIN EC PARAMETERS-----\nAAAA\n-----BEGIN EC PRIVATE KEY-----" . str_repeat('-', 1024 * 1024) . 'x';

        $start = microtime(true);
        try {
            EC::load($key);
            $this->fail('NoKeyLoadedException should have been thrown');
        } catch (NoKeyLoadedException) {
        }
        $this->assertLessThan(3, microtime(true) - $start);
    }

    // openssl ecparam -name secp256k1 -genkey -noout -out secp256k1.pem
    public function testPKCS1PrivateKey(): void
    {
        $key = PublicKeyLoader::load($expected = '-----BEGIN EC PRIVATE KEY-----
MHQCAQEEIEzUawcXqUsQhaEQ51JLeOIY0ddzlO2nNgwDk32ETqwkoAcGBSuBBAAK
oUQDQgAEFuVcVb9iCUhg2cknHPE+BouHGhQ39ORjMaMI3T4RfRxr6dj5HAXdEqVZ
1W94KMe30ndmTndcJ8BPeT1Dd15FdQ==
-----END EC PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('secp256k1', $key->getCurve());
        $this->assertSameNL($expected, $key->toString('PKCS1'));
    }

    // openssl ecparam -name secp256k1 -genkey -noout -out secp256k1.pem -param_enc explicit
    public function testPKCS1PrivateKeySpecifiedCurve(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN EC PRIVATE KEY-----
MIIBEwIBAQQgFr6TF5meGfgCXDqVxoSEltGI+T94G42PPbA6/ibq+ouggaUwgaIC
AQEwLAYHKoZIzj0BAQIhAP////////////////////////////////////7///wv
MAYEAQAEAQcEQQR5vmZ++dy7rFWgYpXOhwsHApv82y3OKNlZ8oFbFvgXmEg62ncm
o8RlXaT7/A4RCKj9F7RIpoVUGZxH0I/7ENS4AiEA/////////////////////rqu
3OavSKA7v9JejNA2QUECAQGhRANCAASCTRhjXqmdbqphSdxNkfTNAOmDW5cZ5fnZ
ys0Tk4pUv/XdiMZtVCGTNsotGeFbT5X64JkP/BFi3PVqjwy2VhOc
-----END EC PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('secp256k1', $key->getCurve());

        // this key and the above key have a few small differences.
        // in both keys the coefficient's are 0 and 7. in the above
        // key both coefficients are encoded using a single byte.
        // in the following key the coefficient's are encoded
        // as 32 bytes (ie. the length of the reduction prime).
        // eg. one byte null padded to 32 bytes.
        // also, in the above key the cofactor (1; optional) is
        // included whereas in the following key it is not
        $expected = '-----BEGIN EC PRIVATE KEY-----
MIIBTgIBAQQgFr6TF5meGfgCXDqVxoSEltGI+T94G42PPbA6/ibq+ouggeAwgd0C
AQEwLAYHKoZIzj0BAQIhAP////////////////////////////////////7///wv
MEQEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABCAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAABwRBBHm+Zn753LusVaBilc6HCwcCm/zbLc4o
2VnygVsW+BeYSDradyajxGVdpPv8DhEIqP0XtEimhVQZnEfQj/sQ1LgCIQD/////
///////////////+uq7c5q9IoDu/0l6M0DZBQaFEA0IABIJNGGNeqZ1uqmFJ3E2R
9M0A6YNblxnl+dnKzROTilS/9d2Ixm1UIZM2yi0Z4VtPlfrgmQ/8EWLc9WqPDLZW
E5w=
-----END EC PRIVATE KEY-----';
        PKCS1::useSpecifiedCurve();
        $this->assertSameNL($expected, $key->toString('PKCS1'));
    }

    // openssl ecparam -name secp256k1 -genkey -noout -out secp256k1.pem
    // openssl pkcs8 -topk8 -nocrypt -in secp256k1.pem -out secp256k1-2.pem
    public function testPKCS8PrivateKey(): void
    {
        $key = PublicKeyLoader::load($expected = '-----BEGIN PRIVATE KEY-----
MIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgAYCXwnhqMT6fCIKIkQ0w
cac7QqHrn4TCQMF9a+im74WhRANCAATwCjyGuP8xQbvVjznqazL36oeAnD32I+X2
+wscW3OmyTDpk41HaWYPh+j+BoufsSkCwf8dBRGEQbCieZbbZogy
-----END PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('secp256k1', $key->getCurve());
        $this->assertSameNL($expected, $key->toString('PKCS8'));
    }

    // openssl ecparam -name secp256k1 -genkey -noout -out secp256k1.pem -param_enc explicit
    // openssl pkcs8 -topk8 -nocrypt -in secp256k1.pem -out secp256k1-2.pem
    public function testPKCS8PrivateKeySpecifiedCurve(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN PRIVATE KEY-----
MIIBIwIBADCBrgYHKoZIzj0CATCBogIBATAsBgcqhkjOPQEBAiEA////////////
/////////////////////////v///C8wBgQBAAQBBwRBBHm+Zn753LusVaBilc6H
CwcCm/zbLc4o2VnygVsW+BeYSDradyajxGVdpPv8DhEIqP0XtEimhVQZnEfQj/sQ
1LgCIQD////////////////////+uq7c5q9IoDu/0l6M0DZBQQIBAQRtMGsCAQEE
IKFfw3vfd5pqA5SZOTFtpr7hdJoKP/rmTPMCggkAOA35oUQDQgAEnX66+UCzUW3T
/fkLGIIfZjJm5bIMwAV85LpDom2hI441JRx+/W4WqtGuW+B/LABS6ZHp+qzepThC
HsjS3Q9Pew==
-----END PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('secp256k1', $key->getCurve());

        // see testPKCS1PrivateKeySpecifiedCurve for an explanation
        // of how this key and the above key differ
        $expected = '-----BEGIN PRIVATE KEY-----
MIIBXgIBADCB6QYHKoZIzj0CATCB3QIBATAsBgcqhkjOPQEBAiEA////////////
/////////////////////////v///C8wRAQgAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHBEEE
eb5mfvncu6xVoGKVzocLBwKb/NstzijZWfKBWxb4F5hIOtp3JqPEZV2k+/wOEQio
/Re0SKaFVBmcR9CP+xDUuAIhAP////////////////////66rtzmr0igO7/SXozQ
NkFBBG0wawIBAQQgoV/De993mmoDlJk5MW2mvuF0mgo/+uZM8wKCCQA4DfmhRANC
AASdfrr5QLNRbdP9+QsYgh9mMmblsgzABXzkukOibaEjjjUlHH79bhaq0a5b4H8s
AFLpken6rN6lOEIeyNLdD097
-----END PRIVATE KEY-----';
        PKCS8::useSpecifiedCurve();
        $this->assertSameNL($expected, $key->toString('PKCS8'));
    }

    // openssl ecparam -name sect113r1 -genkey -noout -out sect113r1.pem
    public function testBinaryPKCS1PrivateKey(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN EC PRIVATE KEY-----
MEECAQEEDwBZdP4eSzKk/uQa6jdtfKAHBgUrgQQABKEiAyAABAHqCoNb++mK5qvE
c4rCzQEuI19czqvXpEPcAWSXew==
-----END EC PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('sect113r1', $key->getCurve());

        // the difference between this and the above key is that
        // the privateKey part of the above key has a leading null
        // byte whereas this one doesn't
        $expected = '-----BEGIN EC PRIVATE KEY-----
MEACAQEEDll0/h5LMqT+5BrqN218oAcGBSuBBAAEoSIDIAAEAeoKg1v76Yrmq8Rz
isLNAS4jX1zOq9ekQ9wBZJd7
-----END EC PRIVATE KEY-----';

        PKCS1::useNamedCurve();
        $this->assertSameNL($expected, $key->toString('PKCS1'));
    }

    // openssl ecparam -name sect113r1 -genkey -noout -out sect113r1.pem -param_enc explicit
    public function testBinaryPKCS1PrivateKeySpecifiedCurve(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN EC PRIVATE KEY-----
MIHNAgEBBA8AuSc4BeeyYTq9rbSDuL2ggZIwgY8CAQEwHAYHKoZIzj0BAjARAgFx
BgkqhkjOPQECAwICAQkwNwQOMIglDKbnx/5knOhYIPcEDui+5NPiJgdEGIvg6ccj
AxUAEOcjqxTWluZ2h1YVF1b+v4/LSakEHwQAnXNhbzX0qxQH1zViwQ8ApSgwJ3lY
7oTRMV7TGIYCDwEAAAAAAAAA2czsijnlbwIBAqEiAyAABAFC7c50y7uw+iuHeMCt
WwCpKNBUcVeiHme609Dv/g==
-----END EC PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('sect113r1', $key->getCurve());

        // this key and the above key have a few small differences.
        // the above key has the (optional) seed for the verifiably
        // random function whereas the following key does not.
        // also, in the above key the cofactor (1; optional) is
        // included whereas in the following key it is not;
        // finally, in the above the privateKey has a leading null
        // byte whereas it doesn't in the following key
        $expected = '-----BEGIN EC PRIVATE KEY-----
MIGwAgEBBA65JzgF57JhOr2ttIO4vaB3MHUCAQEwHAYHKoZIzj0BAjARAgFxBgkq
hkjOPQECAwICAQkwIAQOMIglDKbnx/5knOhYIPcEDui+5NPiJgdEGIvg6ccjBB8E
AJ1zYW819KsUB9c1YsEPAKUoMCd5WO6E0TFe0xiGAg8BAAAAAAAAANnM7Io55W+h
IgMgAAQBQu3OdMu7sPorh3jArVsAqSjQVHFXoh5nutPQ7/4=
-----END EC PRIVATE KEY-----';
        PKCS1::useSpecifiedCurve();
        $this->assertSameNL($expected, $key->toString('PKCS1'));

        $this->assertFalse($key->hasPassword());
        $key = $key->withPassword('password');
        $this->assertTrue($key->hasPassword());
        $key = $key->withoutPassword();
        $this->assertFalse($key->hasPassword());
    }

    // openssl ecparam -name sect113r1 -genkey -noout -out sect113r1.pem
    // openssl pkcs8 -topk8 -nocrypt -in sect113r1.pem -out sect113r1-2.pem
    // sect113r1's reduction polynomial is a trinomial
    public function testBinaryPKCS8PrivateKey(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN PRIVATE KEY-----
MFECAQAwEAYHKoZIzj0CAQYFK4EEAAQEOjA4AgEBBA8A5OuqAY8HYoFOaz9mE6mh
IgMgAAQASF3rOTPXvH0QdRBvsrMBdLMf27yd8AWABrZTxvI=
-----END PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('sect113r1', $key->getCurve());

        // the difference between this and the above key is that
        // the privateKey part of the above key has a leading null
        // byte whereas this one doesn't
        $expected = '-----BEGIN PRIVATE KEY-----
MFACAQAwEAYHKoZIzj0CAQYFK4EEAAQEOTA3AgEBBA7k66oBjwdigU5rP2YTqaEi
AyAABABIXes5M9e8fRB1EG+yswF0sx/bvJ3wBYAGtlPG8g==
-----END PRIVATE KEY-----';

        PKCS8::useNamedCurve();
        $this->assertSameNL($expected, $key->toString('PKCS8'));
    }

    // openssl ecparam -name sect113r1 -genkey -noout -out sect113r1.pem -param_enc explicit
    // openssl pkcs8 -topk8 -nocrypt -in sect113r1.pem -out sect113r1-2.pem
    public function testBinaryPKCS8PrivateKeySpecifiedCurve(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN PRIVATE KEY-----
MIHdAgEAMIGbBgcqhkjOPQIBMIGPAgEBMBwGByqGSM49AQIwEQIBcQYJKoZIzj0B
AgMCAgEJMDcEDjCIJQym58f+ZJzoWCD3BA7ovuTT4iYHRBiL4OnHIwMVABDnI6sU
1pbmdodWFRdW/r+Py0mpBB8EAJ1zYW819KsUB9c1YsEPAKUoMCd5WO6E0TFe0xiG
Ag8BAAAAAAAAANnM7Io55W8CAQIEOjA4AgEBBA8AXtfDMRsRTx8snPbWHquhIgMg
AAQA9xdWGJ6vV23+vkdq0C8BLJVg5E3amMyf/5keGa4=
-----END PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('sect113r1', $key->getCurve());
        $this->assertSame(120, $key->getLength());

        // see testBinaryPKCS1PrivateKeySpecifiedCurve() for an
        // explanation of the differences between the above key
        // and the following key
        $expected = '-----BEGIN PRIVATE KEY-----
MIHBAgEAMIGABgcqhkjOPQIBMHUCAQEwHAYHKoZIzj0BAjARAgFxBgkqhkjOPQEC
AwICAQkwIAQOMIglDKbnx/5knOhYIPcEDui+5NPiJgdEGIvg6ccjBB8EAJ1zYW81
9KsUB9c1YsEPAKUoMCd5WO6E0TFe0xiGAg8BAAAAAAAAANnM7Io55W8EOTA3AgEB
BA5e18MxGxFPHyyc9tYeq6EiAyAABAD3F1YYnq9Xbf6+R2rQLwEslWDkTdqYzJ//
mR4Zrg==
-----END PRIVATE KEY-----';
        PKCS8::useSpecifiedCurve();
        $this->assertSameNL($expected, $key->toString('PKCS8'));
    }

    // openssl ecparam -name sect131r1 -genkey -noout -out sect131r1.pem -param_enc explicit
    // sect131r1's reduction polynomial is a pentanomial
    public function testBinaryPentanomialPKCS1PrivateKey(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN EC PRIVATE KEY-----
MIHoAgEBBBECPEK9NCISWf2riBsORoTM+6CBpzCBpAIBATAlBgcqhkjOPQECMBoC
AgCDBgkqhkjOPQECAwMwCQIBAgIBAwIBCDA9BBEHoRsJp2tWIURBj/P/jCVwuAQR
AhfAVhCIS2O5xscpFnj500EDFQBNaW5naHVhUXWYW9OtutohtDqX4gQjBACBuvkf
35gzxA+cGBNDY4OZB4xufqOMAB9zyBNLG0754VACEQQAAAAAAAAAAjEjlTqUZLVN
AgECoSYDJAAEBEIolGjo5lnsYqNagqYPOaEGOglkllDO2aWPtB6n+x/WXw==
-----END EC PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('sect131r1', $key->getCurve());

        // see testBinaryPKCS1PrivateKeySpecifiedCurve() for an
        // explanation of the differences between the above key
        // and the following key
        $expected = '-----BEGIN EC PRIVATE KEY-----
MIHOAgEBBBECPEK9NCISWf2riBsORoTM+6CBjTCBigIBATAlBgcqhkjOPQECMBoC
AgCDBgkqhkjOPQECAwMwCQIBAgIBAwIBCDAmBBEHoRsJp2tWIURBj/P/jCVwuAQR
AhfAVhCIS2O5xscpFnj500EEIwQAgbr5H9+YM8QPnBgTQ2ODmQeMbn6jjAAfc8gT
SxtO+eFQAhEEAAAAAAAAAAIxI5U6lGS1TaEmAyQABARCKJRo6OZZ7GKjWoKmDzmh
BjoJZJZQztmlj7Qep/sf1l8=
-----END EC PRIVATE KEY-----';
        PKCS1::useSpecifiedCurve();
        $this->assertSameNL($expected, $key->toString('PKCS1'));
    }

    // from https://tools.ietf.org/html/draft-ietf-curdle-pkix-07#section-10.1
    public function testEd25519PublicKey(): void
    {
        $expected = '-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PUBLIC KEY-----';
        $key = PublicKeyLoader::load($expected);
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSameNL('Ed25519', $key->getCurve());
        $this->assertSameNL($expected, $key->toString('PKCS8'));
    }

    // from https://tools.ietf.org/html/draft-ietf-curdle-pkix-07#section-10.3
    public function testEd25519PrivateKey(): void
    {
        // without public key (public key should be derived)
        $expected = '-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----';
        $key = PublicKeyLoader::load($expected);
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL($expected, $key->toString('PKCS8'));
        $this->assertSameNL('Ed25519', $key->getCurve());
        $this->assertSameNL('Ed25519', $key->getPublicKey()->getCurve());

        // with public key
        $key = PublicKeyLoader::load('-----BEGIN PRIVATE KEY-----
MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB
Z9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('Ed25519', $key->getCurve());
        $this->assertSameNL('Ed25519', $key->getPublicKey()->getCurve());

        // the above key not only omits NULL - it also includes a
        // unstructuredName attribute with a value of "Curdle Chairs"
        // that the following key does not have
        $key = PublicKeyLoader::load('-----BEGIN PRIVATE KEY-----
MFMCAQEwBwYDK2VwBQAEIgQg1O5y2/kTWErVttjx92n4rTr+fCjL8dT74Jeoj0R1
WEKBIQAZv0QJaYTN/oVBusFn3DuWyFCGqjC2tssMXDitcDFm4Q==
-----END PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('Ed25519', $key->getCurve());
        $this->assertSameNL('Ed25519', $key->getPublicKey()->getCurve());
    }

    // Generate with:
    // openssl genpkey -algorithm ed448 | openssl ec -pubout
    public function testEd448PublicKey(): void
    {
        $expected = '-----BEGIN PUBLIC KEY-----
MEMwBQYDK2VxAzoAsA7zbld48IfDhm7Qd6FYrvnljtjhPRRqZi04NWyj8VXrWe1x
BMLQFJEE0JDmKayUWpUWsRXwmb6A
-----END PUBLIC KEY-----';
        $key = PublicKeyLoader::load($expected);
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSameNL('Ed448', $key->getCurve());
        $this->assertSameNL($expected, $key->toString('PKCS8'));
    }

    // Generate with:
    // openssl genpkey -algorithm ed448
    public function testEd448PrivateKey(): void
    {
        $expected = '-----BEGIN PRIVATE KEY-----
MEcCAQAwBQYDK2VxBDsEOettXaJYob4hJNKJNOD+FfMvdesLKNp0KwochI6AKmAb
tWhtkn99WOjd1PsGMh9zz2Vhdg3MwasOMQ==
-----END PRIVATE KEY-----';
        $key = PublicKeyLoader::load($expected);
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL($expected, $key->toString('PKCS8'));
        $this->assertSameNL('Ed448', $key->getCurve());
        $this->assertSameNL('Ed448', $key->getPublicKey()->getCurve());
    }

    /**
     * @return iterable<string, array{string, string, ?string}>
     */
    public static function edDSAKeysAndEngines(): iterable
    {
        // the keys are from testEd25519PrivateKey() and testEd448PrivateKey(). get the public keys with:
        // openssl pkey -in private.pem -pubout
        $ed25519 = ['-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC
-----END PRIVATE KEY-----', '-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PUBLIC KEY-----'];
        $ed448 = ['-----BEGIN PRIVATE KEY-----
MEcCAQAwBQYDK2VxBDsEOettXaJYob4hJNKJNOD+FfMvdesLKNp0KwochI6AKmAb
tWhtkn99WOjd1PsGMh9zz2Vhdg3MwasOMQ==
-----END PRIVATE KEY-----', '-----BEGIN PUBLIC KEY-----
MEMwBQYDK2VxAzoANz+HazUgsMILx5v2JO8iH14YjnRQfL8tIzHCyr7gkmAlsqcp
4VVNlNNr7XY1i12uEW59l7clg9oA
-----END PUBLIC KEY-----'];

        yield 'Ed25519, no forced engine' => [...$ed25519, null];
        yield 'Ed25519, PHP' => [...$ed25519, 'PHP'];
        yield 'Ed25519, libsodium' => [...$ed25519, 'libsodium'];
        yield 'Ed25519, OpenSSL' => [...$ed25519, 'OpenSSL'];
        yield 'Ed448, no forced engine' => [...$ed448, null];
        yield 'Ed448, PHP' => [...$ed448, 'PHP'];
        yield 'Ed448, OpenSSL' => [...$ed448, 'OpenSSL'];
    }

    #[DataProvider('edDSAKeysAndEngines')]
    public function testEdDSAPublicKeyIsDerived(string $private, string $public, ?string $engine): void
    {
        if ($engine === 'libsodium' && !function_exists('sodium_crypto_sign_seed_keypair')) {
            self::markTestSkipped('libsodium is not available');
        }
        if ($engine === 'OpenSSL' && !function_exists('openssl_pkey_get_private')) {
            self::markTestSkipped('OpenSSL is not available');
        }

        EC::forceEngine($engine);
        try {
            $key = EC::loadPrivateKeyFormat('PKCS8', $private);
            $this->assertSameNL($public, $key->getPublicKey()->toString('PKCS8'));
        } finally {
            EC::forceEngine();
        }
    }

    public function testEd448PublicKeyIsNotDerivedWithForcedLibsodium(): void
    {
        EC::forceEngine('libsodium');
        $this->expectException(BadConfigurationException::class);
        try {
            EC::loadPrivateKeyFormat('PKCS8', '-----BEGIN PRIVATE KEY-----
MEcCAQAwBQYDK2VxBDsEOettXaJYob4hJNKJNOD+FfMvdesLKNp0KwochI6AKmAb
tWhtkn99WOjd1PsGMh9zz2Vhdg3MwasOMQ==
-----END PRIVATE KEY-----');
        } finally {
            EC::forceEngine();
        }
    }

    public function testPuTTYnistp256(): void
    {
        $key = PublicKeyLoader::load($expected = 'PuTTY-User-Key-File-2: ecdsa-sha2-nistp256
Encryption: none
Comment: ecdsa-key-20181105
Public-Lines: 3
AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJEXCsWA8s18
m25MJlVE1urbXPYFi4q8oMbb2H0kE2f5WPxizsKXRmb1J68paXQizryL9fC4FTqI
CJ1+UnaPfk0=
Private-Lines: 1
AAAAIQDwaPlajbXY1SxhuwsUqN1CEZ5g4adsbmJsKm+ZbUVm4g==
Private-MAC: b85ca0eb7c612df5d18af85128821bd53faaa3ef
');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('secp256r1', $key->getCurve());

        PuTTY::setComment('ecdsa-key-20181105');
        $this->assertSameNL($expected, $key->toString('PuTTY'));

        $key = PublicKeyLoader::load($expected = 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJEXCsWA8s18m25MJlVE1urbXPYFi4q8oMbb2H0kE2f5WPxizsKXRmb1J68paXQizryL9fC4FTqICJ1+UnaPfk0= ecdsa-key-20181105');
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSameNL('secp256r1', $key->getCurve());

        OpenSSH::setComment('ecdsa-key-20181105');
        $this->assertSameNL($expected, $key->toString('OpenSSH'));
    }

    public function testPuTTYnistp384(): void
    {
        $key = PublicKeyLoader::load($expected = 'PuTTY-User-Key-File-2: ecdsa-sha2-nistp384
Encryption: none
Comment: ecdsa-key-20181105
Public-Lines: 3
AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBOI53wHG3Cdc
AJZq5PXWZAEAxxsNVFQlQgOX9toWEOgqQF5LbK2nWLKRvaHMzocUXaTYZDccSS0A
TZFPT3j1Er1LU9cu4PHpyS07v262jdzkxIvKCPcAeISuV80MC7rHog==
Private-Lines: 2
AAAAMQCEMkGMDg6N7bUqdvLXe0YmY4qBSi8hmAuMvU38RDoVFVmV+R4RYmMueyrX
be9Oyus=
Private-MAC: 97a990a3d5f6b8f268d4be9c4ab9ebfd8fa79849
');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('secp384r1', $key->getCurve());

        PuTTY::setComment('ecdsa-key-20181105');
        $this->assertSameNL($expected, $key->toString('PuTTY'));

        $key = PublicKeyLoader::load($expected = 'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBOI53wHG3CdcAJZq5PXWZAEAxxsNVFQlQgOX9toWEOgqQF5LbK2nWLKRvaHMzocUXaTYZDccSS0ATZFPT3j1Er1LU9cu4PHpyS07v262jdzkxIvKCPcAeISuV80MC7rHog== ecdsa-key-20181105');
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSameNL('secp384r1', $key->getCurve());

        OpenSSH::setComment('ecdsa-key-20181105');
        $this->assertSameNL($expected, $key->toString('OpenSSH'));
    }

    public function testPuTTYnistp521(): void
    {
        $key = PublicKeyLoader::load($expected = 'PuTTY-User-Key-File-2: ecdsa-sha2-nistp521
Encryption: none
Comment: ecdsa-key-20181105
Public-Lines: 4
AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAF1Eg0MjaJw
ooFj6HCNh4RWbvmQRY+sdczJyBdT3EaTc/6IUcCfW7w7rAeRp2CDdE9RlAVD8IuL
qW7DJH06Xeov8wBO5G6jUqXu0rlHsOSiC6VcCxBJuWVNB1IorHnS7PX0f6HdLlIE
me73P77drqpn5YY0XLtP6hFrF7H5XfCxpNyaJA==
Private-Lines: 2
AAAAQgHJl8/dIArolFymdzhagXCfd2l8UF3CQXWGVGDQ0R04nnntlyztYiVdRXXK
r84NnzS7dJcAsR9YaUOZ69NRKNiUAQ==
Private-MAC: 6d49ce289b85549a43d74422dd8bb3ba8798c72c
');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('secp521r1', $key->getCurve());

        PuTTY::setComment('ecdsa-key-20181105');
        $this->assertSameNL($expected, $key->toString('PuTTY'));

        $key = PublicKeyLoader::load($expected = 'ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAF1Eg0MjaJwooFj6HCNh4RWbvmQRY+sdczJyBdT3EaTc/6IUcCfW7w7rAeRp2CDdE9RlAVD8IuLqW7DJH06Xeov8wBO5G6jUqXu0rlHsOSiC6VcCxBJuWVNB1IorHnS7PX0f6HdLlIEme73P77drqpn5YY0XLtP6hFrF7H5XfCxpNyaJA== ecdsa-key-20181105');
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSameNL('secp521r1', $key->getCurve());

        OpenSSH::setComment('ecdsa-key-20181105');
        $this->assertSameNL($expected, $key->toString('OpenSSH'));
    }

    public function testPuTTYed25519(): void
    {
        $key = PublicKeyLoader::load($expected = 'PuTTY-User-Key-File-2: ssh-ed25519
Encryption: none
Comment: ed25519-key-20181105
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIC6I6RyYAqtBcWXws9EDqGbhFtc5rKG4NMn/G7te
mQtu
Private-Lines: 1
AAAAIAHu1uI7dxFzo/SleEI2CekXKmgqlXwOgvfaRWxiX4Jd
Private-MAC: 8a06821a1c8b8b40fc40f876e543c4ea3fb81bb9
');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('Ed25519', $key->getCurve());

        PuTTY::setComment('ed25519-key-20181105');
        $this->assertSameNL($expected, $key->toString('PuTTY'));

        $key = PublicKeyLoader::load($expected = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC6I6RyYAqtBcWXws9EDqGbhFtc5rKG4NMn/G7temQtu ed25519-key-20181105');
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSameNL('Ed25519', $key->getCurve());

        OpenSSH::setComment('ed25519-key-20181105');
        $this->assertSameNL($expected, $key->toString('OpenSSH'));
    }

    public function testPuTTYEncryptedEd25519(): void
    {
        $key = EC::createKey('Ed25519');
        $versions = function_exists('sodium_crypto_pwhash') ? [2, 3] : [2];
        foreach ($versions as $version) {
            $putty = $key->withPassword('demo')->toString('PuTTY', ['version' => $version]);
            $loaded = PublicKeyLoader::load($putty, 'demo');
            $this->assertInstanceOf(PrivateKey::class, $loaded);
            $this->assertSame($key->toString('PKCS8'), $loaded->withPassword()->toString('PKCS8'));
        }
    }

    public function testlibsodium(): void
    {
        if (!function_exists('sodium_crypto_sign_keypair')) {
            self::markTestSkipped('libsodium extension is not available.');
        }

        $kp = sodium_crypto_sign_keypair();

        $key = EC::loadFormat('libsodium', $expected = sodium_crypto_sign_secretkey($kp));
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('Ed25519', $key->getCurve());
        $this->assertSameNL($expected, $key->toString('libsodium'));

        $key = EC::loadFormat('libsodium', $expected = sodium_crypto_sign_publickey($kp));
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSameNL('Ed25519', $key->getCurve());
        $this->assertSameNL($expected, $key->toString('libsodium'));
    }

    // ssh-keygen -t ed25519
    public function testOpenSSHPrivateKey(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCpm7dS1/WDTW+uuhp2+aFLPKaJle6+oJqDGLXhlQAX4AAAAJg8TmN5PE5j
eQAAAAtzc2gtZWQyNTUxOQAAACCpm7dS1/WDTW+uuhp2+aFLPKaJle6+oJqDGLXhlQAX4A
AAAEDltCTSbrr42IS4hhkS6ly0W2XItRQwxjLT+03bIyA+V6mbt1LX9YNNb666Gnb5oUs8
pomV7r6gmoMYteGVABfgAAAAD3ZhZ3JhbnRAdmFncmFudAECAwQFBg==
-----END OPENSSH PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSameNL('Ed25519', $key->getCurve());

        // testing this key is a little difficult because of this format's
        // two back to back checkint fields. both fields correspond to the
        // same randomly generated number. ostensibly this let's you verify
        // successful decryption of encrypted keys but phpseclib doesn't
        // support encrypted keys
        // none-the-less, because of the randomized component we can't easily
        // see if the key string is equal to another known string
        $key2 = PublicKeyLoader::load($key->toString('OpenSSH'));
        $this->assertInstanceOf(PrivateKey::class, $key2);
        $this->assertSameNL('Ed25519', $key2->getCurve());
    }

    // from https://www.w3.org/TR/xmldsig-core/#sec-RFC4050Compat
    public function testXMLKey(): void
    {
        $key = PublicKeyLoader::load($orig = '<ECDSAKeyValue xmlns="http://www.w3.org/2001/04/xmldsig-more#">
<DomainParameters>
  <NamedCurve URN="urn:oid:1.2.840.10045.3.1.7" />
</DomainParameters>
<PublicKey>
  <X Value="58511060653801744393249179046482833320204931884267326155134056258624064349885" />
  <Y Value="102403352136827775240910267217779508359028642524881540878079119895764161434936" />
</PublicKey>
</ECDSAKeyValue>');
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSameNL('secp256r1', $key->getCurve());

        XML::enableRFC4050Syntax();

        $dom = new \DOMDocument();
        $dom->preserveWhiteSpace = false;
        $dom->loadXML($orig);
        $expected = $dom->C14N();

        $dom->loadXML($key->toString('XML'));
        $actual = $dom->C14N();

        $this->assertSameNL($expected, $actual);
    }

    public function testXMLDoctype(): void
    {
        $key = '<?xml version="1.0"?>
<!DOCTYPE ECDSAKeyValue [<!ENTITY x "58511060653801744393249179046482833320204931884267326155134056258624064349885">]>
<ECDSAKeyValue>
<DomainParameters>
  <NamedCurve URN="urn:oid:1.2.840.10045.3.1.7" />
</DomainParameters>
<PublicKey>
  <X Value="&x;" />
  <Y Value="102403352136827775240910267217779508359028642524881540878079119895764161434936" />
</PublicKey>
</ECDSAKeyValue>';

        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load($key);
    }

    public function testXMLRoundTrip(): void
    {
        $key = EC::loadFormat('XML', self::rfc4050Key());
        foreach ([false, true] as $rfc4050) {
            $rfc4050 ? XML::enableRFC4050Syntax() : XML::disableRFC4050Syntax();
            foreach ([true, false] as $namedCurve) {
                $xml = $key->toString('XML', ['namedCurve' => $namedCurve]);
                $this->assertSame($xml, EC::loadFormat('XML', $xml)->toString('XML', ['namedCurve' => $namedCurve]));
            }
        }
    }

    public function testXMLKeyWithDuplicateElements(): void
    {
        $key = EC::loadFormat('XML', self::rfc4050Key());
        foreach ([false, true] as $rfc4050) {
            $rfc4050 ? XML::enableRFC4050Syntax() : XML::disableRFC4050Syntax();
            $this->assertDuplicateRejected($key->toString('XML'), 'NamedCurve', '#<NamedCurve [^>]+/>#');
            $this->assertDuplicateRejected($key->toString('XML', ['namedCurve' => false]), 'Order', '#<Order>[^<]+</Order>#');
        }

        // the valid coordinates come first, which are the ones that used to be used
        $this->assertDuplicateRejected(self::rfc4050Key(), 'Public Key / X coordinate', '#<X Value="\d+" />#', '<X Value="0" />');
        $this->assertDuplicateRejected(self::rfc4050Key(), 'Public Key / Y coordinate', '#<Y Value="\d+" />#', '<Y Value="0" />');
    }

    public function testXMLBinaryCurveRFC4050(): void
    {
        self::requireInternals(XML::class);

        // RFC4050 encodes characteristic-two field elements as octet strings. these are sect163r2's base point
        // coordinates from SEC 2
        $x = '03f0eba16286a2d57ea0991168d4994637e8343e36';
        $y = '00d51fbc6c71a0094fa2cdd545b11c5c0c797324f1';

        XML::enableRFC4050Syntax();
        $curve = new sect163r2();
        $xml = XML::savePublicKey($curve, $curve->getBasePoint());
        $this->assertStringContainsString("<X Value=\"$x\" />", $xml);
        $this->assertStringContainsString("<Y Value=\"$y\" />", $xml);

        $key = XML::load($xml);
        $this->assertSame($x, $key['QA'][0]->toHex());
        $this->assertSame($y, $key['QA'][1]->toHex());

        // the decimal coordinates that used to be written aren't octet strings
        $xml = str_replace($x, (new BigInteger($x, 16))->toString(), $xml);
        try {
            XML::load($xml);
            $this->fail('A binary curve coordinate that is not an octet string should not have been loaded');
        } catch (UnexpectedValueException $e) {
            $this->assertSame('Coordinates for binary curves must be hex encoded octet strings as long as the field', $e->getMessage());
        }
    }

    private function assertDuplicateRejected(string $xml, string $name, string $pattern, string $duplicate = '\0'): void
    {
        $xml = preg_replace($pattern, '\0' . $duplicate, $xml, 1, $count);
        $this->assertSame(1, $count);
        try {
            EC::loadFormat('XML', $xml);
            $this->fail("A key with two of $name should not have been loaded");
        } catch (UnexpectedValueException $e) {
            $this->assertSame("Exactly one $name must be present", $e->getMessage());
        }
    }

    // from https://www.w3.org/TR/xmldsig-core/#sec-RFC4050Compat
    private static function rfc4050Key(): string
    {
        return '<ECDSAKeyValue xmlns="http://www.w3.org/2001/04/xmldsig-more#">
<DomainParameters>
  <NamedCurve URN="urn:oid:1.2.840.10045.3.1.7" />
</DomainParameters>
<PublicKey>
  <X Value="58511060653801744393249179046482833320204931884267326155134056258624064349885" />
  <Y Value="102403352136827775240910267217779508359028642524881540878079119895764161434936" />
</PublicKey>
</ECDSAKeyValue>';
    }

    public function assertSameNL(string $expected, string $actual, string $message = ''): void
    {
        $expected = str_replace("\r\n", "\n", $expected);
        $actual = str_replace("\r\n", "\n", $actual);
        $this->assertSame($expected, $actual, $message);
    }

    public function testOpenSSHPrivateEC(): void
    {
        $key = '-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQTk2tbDiyQPzljR+LLIsMzJiwqkfHkG
StUt3kO00FKMoYv3RJfP6mqdE3E3pPcT5cBg4yB+KzYsYDxwuBc03oQcAAAAqCTU2l0k1N
pdAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOTa1sOLJA/OWNH4
ssiwzMmLCqR8eQZK1S3eQ7TQUoyhi/dEl8/qap0TcTek9xPlwGDjIH4rNixgPHC4FzTehB
wAAAAgZ8mK8+EsQ46susQn4mwMNmpvTaKX9Q9KDvOrzotP2qgAAAAMcm9vdEB2YWdyYW50
AQIDBA==
-----END OPENSSH PRIVATE KEY-----';

        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PrivateKey::class, $key);

        $key2 = PublicKeyLoader::load($key->toString('OpenSSH'));
        $this->assertInstanceOf(PrivateKey::class, $key2);

        $sig = $key->sign('zzz');

        $key = 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOTa1sOLJA/OWNH4ssiwzMmLCqR8eQZK1S3eQ7TQUoyhi/dEl8/qap0TcTek9xPlwGDjIH4rNixgPHC4FzTehBw= root@vagrant';
        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $key);

        $this->assertTrue($key->verify('zzz', $sig));
    }

    // openssl ecparam -name prime256v1 -genkey -noout -param_enc explicit
    public function testSpecifiedCurveToOtherFormats(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN EC PRIVATE KEY-----
MIIBaAIBAQQg4FJEoVm5DhftCVK/y4kIGXgoZnLzAdVgg5F1PEaQ6laggfowgfcC
AQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////
MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr
vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEE
axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54W
K84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8
YyVRAgEBoUQDQgAE8lmDG2sVe/gXRiD6HB4rShsEKJabRW4z/2B3a+dURzwSZ5Bw
Je0YxgYbzBTaHxwxFwjUDUdEYvScXa2BiqmuKw==
-----END EC PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSame('secp256r1', $key->getCurve());

        foreach (['OpenSSH', 'PuTTY', 'JWK'] as $format) {
            $key2 = PublicKeyLoader::load($key->toString($format));
            $this->assertInstanceOf(PrivateKey::class, $key2);
            $this->assertSame($key->toString('PKCS8'), $key2->toString('PKCS8'));
        }

        $public = $key->getPublicKey();
        foreach ([false, true] as $rfc4050) {
            $rfc4050 ? XML::enableRFC4050Syntax() : XML::disableRFC4050Syntax();
            $key2 = EC::loadFormat('XML', $public->toString('XML', ['namedCurve' => false]));
            $this->assertSame($public->toString('OpenSSH'), $key2->toString('OpenSSH'));
        }
    }

    public function testSpecifiedCurveWithoutName(): void
    {
        // secp256r1 with five times its base point as the base point
        $key = PublicKeyLoader::load($expected = '-----BEGIN EC PRIVATE KEY-----
MIIBTgIBAQQgmYVbv4SFpZFa3v9lhArKmnSYCgMkHTxwfgMQ0S0trfuggeAwgd0C
AQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////
MEQEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr
vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwRBBFFZC3pRUUDS14TIVghmj9/vjIL9H1vl
JCFVSg3D0DPt4MF9qJBKcn2K4b82v4p5Jg0BLwDU2AiI0dC7RP2hbaQCIQD/////
AAAAAP//////////vOb6racXnoTzucrC/GMlUaFEA0IABMgMZYCeSvK8qtzPpXbT
3BJv9H/z5zgyiQpMiLp/O3Gs7ZgO4KAKiuWGwpsx+iVIPrwmwGEpSjq7XEsd9oxB
ZSE=
-----END EC PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSame(['specifiedCurve'], array_keys($key->getCurve()));
        $this->assertSameNL($expected, $key->toString('PKCS1'));

        foreach (['OpenSSH', 'PuTTY', 'JWK'] as $format) {
            try {
                $key->toString($format);
                $this->fail("$format should not support specified curves");
            } catch (UnsupportedCurveException $e) {
                $this->assertSame("Specified curves aren't supported", $e->getMessage());
            }
        }
    }

    public function testSpecifiedCurveWithDifferentOrder(): void
    {
        $order = (new secp256r1())->getOrder()->toBytes();
        $key = EC::createKey('secp256r1')->getPublicKey()->toString('PKCS8', ['namedCurve' => false]);
        $key = str_replace($order, substr($order, 0, -1) . "\x4F", ASN1::extractBER($key), $count);
        $this->assertSame(1, $count);
        $this->assertSame(['specifiedCurve'], array_keys(EC::loadFormat('PKCS8', $key)->getCurve()));
    }

    public function testOpenSSHPrivateEd25519(): void
    {
        $key = '-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACChhCZwqkIh43AfURPOgbyYeZRCKvd4jFcyAK4xmiqxQwAAAJDqGgwS6hoM
EgAAAAtzc2gtZWQyNTUxOQAAACChhCZwqkIh43AfURPOgbyYeZRCKvd4jFcyAK4xmiqxQw
AAAEDzL/Yl1Vr/5MxhIIEkVKXBMEIumVG8gUjT9i2PTGSehqGEJnCqQiHjcB9RE86BvJh5
lEIq93iMVzIArjGaKrFDAAAADHJvb3RAdmFncmFudAE=
-----END OPENSSH PRIVATE KEY-----';

        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PrivateKey::class, $key);
        $sig = $key->sign('zzz');
        $sig2 = $key->withSignatureFormat('SSH2')->sign('zzz');

        $key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKGEJnCqQiHjcB9RE86BvJh5lEIq93iMVzIArjGaKrFD root@vagrant';
        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $key);

        $this->assertTrue($key->verify('zzz', $sig));
        $this->assertTrue($key->withSignatureFormat('SSH2')->verify('zzz', $sig2));
    }

    #[Group('github1712')]
    public function testKeyTooLarge(): void
    {
        $this->expectException(UnexpectedValueException::class);

        $key = '-----BEGIN PRIVATE KEY-----
MIIEDwIBADATBgcqhkjOPQIBBggqhkjOPQMBBwSCA/MwggPvAgEBBIID6P//////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////
//////////////////////////////////////////////8=
-----END PRIVATE KEY-----';

        EC::loadFormat('PKCS8', $key);
    }

    #[Group('github1712')]
    public function testLargeCurve25519Key(): void
    {
        $raw = pack('H*', '8426220e7a57dc8d685d3966e3a23600e32563ce6033e07d0c89dbb5bd296577');
        $key = EC::loadFormat('MontgomeryPrivate', $raw);

        $this->assertSameNL($raw, $key->toString('MontgomeryPrivate'));
    }

    #[Group('github2368')]
    public function testMontgomeryPrivateLeadingZero(): void
    {
        $raws = [
            pack('H*', '00a1c3e9b5f7d2e4c6a8b0f1e3d5c7b9a2b4c6d8e0f2a4b6c8d0e2f4a6b8c0d1'),
            pack('H*', '00b2d4f6a8c0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d8e0f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4d6e8f0'),
        ];
        foreach ($raws as $raw) {
            $key = EC::loadPrivateKeyFormat('MontgomeryPrivate', $raw);
            $this->assertSame($raw, $key->toString('MontgomeryPrivate'));
            $this->assertSame(
                $key->getPublicKey()->toString('MontgomeryPublic'),
                EC::loadPrivateKeyFormat('MontgomeryPrivate', $key->toString('MontgomeryPrivate'))->getPublicKey()->toString('MontgomeryPublic')
            );
        }
    }

    public function testOpenSSHEncryptedCreation(): void
    {
        if (PHP_INT_SIZE === 4) {
            self::markTestSkipped('32-bit integers slow OpenSSH encrypted keys down too much');
        }

        $key = EC::createKey('Ed25519');
        // the default of 16 bcrypt rounds takes seconds, and 2 still run bcrypt_pbkdf()'s loop over the rounds
        $key = $key->withPassword('test')->toString('OpenSSH', ['rounds' => 2]);

        $key = PublicKeyLoader::load($key, 'test');
        $this->assertInstanceOf(PrivateKey::class, $key);
    }

    public function testLoadFormatSetsComment(): void
    {
        $private = EC::createKey('Ed25519');
        foreach ([$private, $private->getPublicKey()] as $key) {
            $openSSH = $key->toString('OpenSSH', ['comment' => 'user@host']);
            $this->assertSame('user@host', EC::loadFormat('OpenSSH', $openSSH)->getComment());
        }
    }

    public function testECasJWK(): void
    {
        // keys are from https://datatracker.ietf.org/doc/html/rfc7517#appendix-A

        $plaintext = 'zzz';

        $key = '     {"keys":
       [
         {"kty":"EC",
          "crv":"P-256",
          "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
          "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
           "d":"870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
           "use":"enc",
           "kid":"1"}
        ]
      }';

        $keyWithoutWS = preg_replace('#\s#', '', $key);

        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PrivateKey::class, $key);

        $phpseclibKey = str_replace('=', '', $key->toString('JWK', [
            'use' => 'enc',
            'kid' => '1',
        ]));

        $this->assertSame($keyWithoutWS, $phpseclibKey);

        $sig = $key->sign($plaintext);

        $key = '{"keys":
       [
         {"kty":"EC",
          "crv":"P-256",
          "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
           "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
           "use":"enc",
           "kid":"1"}
        ]
      }';

        $keyWithoutWS = preg_replace('#\s#', '', $key);

        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $key);

        $phpseclibKey = str_replace('=', '', $key->toString('JWK', [
            'use' => 'enc',
            'kid' => '1',
        ]));

        $this->assertSame($keyWithoutWS, $phpseclibKey);

        $this->assertTrue($key->verify($plaintext, $sig));
    }

    public function testEd25519asJWK(): void
    {
        // keys are from https://www.rfc-editor.org/rfc/rfc8037.html#appendix-A

        $plaintext = 'zzz';

        $key = '   {"kty":"OKP","crv":"Ed25519",
   "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    "d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}';

        $keyWithoutWS = preg_replace('#\s#', '', $key);
        $keyWithoutWS = '{"keys":[' . $keyWithoutWS . ']}';

        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PrivateKey::class, $key);

        $phpseclibKey = str_replace('=', '', $key->toString('JWK'));

        $this->assertSame($keyWithoutWS, $phpseclibKey);

        $sig = $key->sign($plaintext);

        $key = '   {"kty":"OKP","crv":"Ed25519",
    "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}';

        $keyWithoutWS = preg_replace('#\s#', '', $key);
        $keyWithoutWS = '{"keys":[' . $keyWithoutWS . ']}';

        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $key);

        $phpseclibKey = str_replace('=', '', $key->toString('JWK'));

        $this->assertSame($keyWithoutWS, $phpseclibKey);

        $this->assertTrue($key->verify($plaintext, $sig));
    }

    public function testNakedPKCS8PubKey(): void
    {
        $key = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErPJyxEu2/oKCrJaaTVTrq39DKJ2XcN6W+k8UvGf+Y/lDWNbFitQocabsDUvSN0edHH3UKP5QPTz4cOlyIPMrXQ==';
        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $key);
    }

    public function testMislabledPKCS8PubKey(): void
    {
        $this->expectException(NoKeyLoadedException::class);

        $key = '-----BEGIN PRIVATE KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErPJyxEu2/oKCrJaaTVTrq39DKJ2X
cN6W+k8UvGf+Y/lDWNbFitQocabsDUvSN0edHH3UKP5QPTz4cOlyIPMrXQ==
-----END PUBLIC KEY-----';
        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $key);
    }

    #[Group('github1956')]
    public function testIEEESignature(): void
    {
        $key = '{"alg":"ES256","crv":"P-256","ext":true,"key_ops":["verify"],"kty":"EC","x":"FKwqyGd4i2NAl8RUXCCBRCAIbcpeGyfyXwgA_AWHb8Y","y":"njxhw5O6zGVkBlcPDKYj0E-6VO1giHTUkJWBhgKNqd8"}';
        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $key);
        $key = $key->withSignatureFormat('IEEE')->withHash('sha384');

        $signature = 'a4f61518323bac50b4f87a0f766ebb10d1db25358a0a20a98dab20be4e9c3be2d77ff5a8415cfce2967999c73d2a49b2d8c01990f72c04d99ebe3c4ebf75b4e9';
        $signature = pack('H*', $signature);

        $this->assertTrue($key->verify('hello world!', $signature));
    }

    public function testExcessivelyLargeBinaryField(): void
    {
        $this->expectException(ResourceLimitException::class);

        $key = '-----BEGIN PUBLIC KEY-----
MIIBDDCB0wYHKoZIzj0CATCBxwIBATAgBgcqhkjOPQECMBUCBH////8GCSqGSM49
AQIDAgICAMEwTQQZABeFj+t6mJdRaeFx93tAh94JisipEd97AQQZAP37Sb/mw6if
rK2qeh5bvHzBwuXYMUeIFAMVABA/rsdNaW5naHVhUXV3f8Wxke8wBDMEAfSBvF8P
+Ep0rWzfb970v2F5YlNy2MDF4QAl45nykDcSzPPqnjoa0X+wsyAbavfOGwUCGQEA
AAAAAAAAAAAAAADH80p3j0Q6zJIOukkCAQIDNAAEAE2mUTAwdPK952h3G8ZinK8B
z9DYTLdGkQDqox3AtEs9nn6kE1O/vHE4bqMegjj4gbA=
-----END PUBLIC KEY-----';
        $key = EC::loadFormat('PKCS8', $key);
        $this->assertInstanceOf(PublicKey::class, $key);
    }

    /**
     * Wycheproof ecdsa_secp256r1_sha256_p1363_test tcId 148 (valid) and 149 (invalid, "incorrect size of signature"):
     * the same r and s, with and without the zero padding the format requires
     */
    public function testIEEESignatureWrongSize(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuYdA5p5hoyXV93LjtcT2f7cVCxap
r+yp3cSvy7b6BUnERugUE45OvILb+Go5AFbUWV3PReOB/vIXpFl9e9UUmA==
-----END PUBLIC KEY-----');
        $this->assertInstanceOf(PublicKey::class, $key);
        $key = $key->withSignatureFormat('IEEE')->withHash('sha256');

        $msg = pack('H*', '313233343030');
        $padded = pack('H*', '000000000000000000000000000000008a598e563a89f526c32ebec8de26367c0000000000000000000000000000000084f633e2042630e99dd0f1e16f7a04bf');
        $stripped = pack('H*', '8a598e563a89f526c32ebec8de26367c84f633e2042630e99dd0f1e16f7a04bf');

        $this->assertTrue($key->verify($msg, $padded));
        $this->assertFalse($key->verify($msg, $stripped));
    }

    public function testIEEESignatureCreate(): void
    {
        $key = PublicKeyLoader::load('-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7+qVCtyt+tV2hTou
kbZNIHu+PaE0osExnxdlkiC+VYqhRANCAAS8yEueJvIAnCk++0rsD8X9dk3hAmyb
4lv6WkjCQU5iksxIG/E60L8IeDZX8+oNzHPjNN5/6MBk0ISrGKyFhlH1
-----END PRIVATE KEY-----');
        $this->assertInstanceOf(PrivateKey::class, $key);

        $priv = $key->withSignatureFormat('IEEE');
        $sig = $priv->sign('ddd');

        $this->assertTrue($key->getPublicKey()->withSignatureFormat('IEEE')->verify('ddd', $sig));
    }

    public function testImplicitCurve(): void
    {
        PKCS1::setImplicitCurve(new secp384r1());

        $key = '-----BEGIN EC PARAMETERS-----
BQA=
-----END EC PARAMETERS-----
-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDBPoZHEeuf9UjjhevAbGxWwsmmWw34vkxJwtZ0AknmSUAHo0OAowJSQ
Stf/0U65RhWgBwYFK4EEACKhZANiAASVZJGIs6m/TZhbFoTwBtpvU1JcyixD2YI3
5YnoIx/6Q1oqJg1vrrmUoXaeEpaO6JH8RgItTl9lYMdmOk5309WJka6tI1QAAK3+
Jq9z4moG4whp3JsuiBQG9wnaHVrQPA4=
-----END EC PRIVATE KEY-----';

        $key = EC::loadFormat('PKCS1', $key);
        $this->assertStringContainsString('-----BEGIN PRIVATE KEY-----', "$key");
        $this->assertSame('secp384r1', $key->getCurve());
    }

    public function testUnencryptedKeyGeneration(): void
    {
        $private = (string) EC::createKey('nistp256');
        $this->assertStringNotContainsString(' ENCRYPTED ', $private);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function outOfRangePrivateKeys(): array
    {
        // ECPrivateKey { 1, privateKey, [0] sect163k1 }: on a binary curve the point at
        // infinity doesn't fail the multiplication, so these loaded
        $key = static fn (string $d): string|false => hex2bin('30' . sprintf('%02x', 14 + strlen($d) / 2) . '020101' . '04' . sprintf('%02x', strlen($d) / 2) . $d . 'a00706052b81040001');
        return [
            'zero (empty)' => [$key('')],
            'zero' => [$key('00')],
            'the order' => [$key('04000000000000000000020108a2e0cc0d99f8a5ef')],
        ];
    }

    /**
     * A private scalar outside [1, n - 1] gives the point at infinity as the public key; the
     * SEC1 loader didn't range check it at all and rangeCheck() let n through, and toString()
     * then failed with "Undefined array key 0"
     */
    #[DataProvider('outOfRangePrivateKeys')]
    public function testPrivateKeyOutOfRange(string $key): void
    {
        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load($key);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function publicKeysAtInfinity(): array
    {
        return [
            // SubjectPublicKeyInfo { id-ecPublicKey prime256v1, BIT STRING 00 }
            'SubjectPublicKeyInfo' => ['3019301306072a8648ce3d020106082a8648ce3d03010703020000'],
            // ECPrivateKey { 1, 53, [0] prime256v1, [1] BIT STRING 00 }
            'ECPrivateKey with publicKey' => ['3018020101040153a00a06082a8648ce3d030107a10403020000'],
        ];
    }

    /**
     * The point at infinity (encoded as the single octet 00) was accepted as a public key;
     * toString() then failed with "Undefined array key 0"
     */
    #[DataProvider('publicKeysAtInfinity')]
    public function testPublicKeyAtInfinityIsRejected(string $key): void
    {
        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load(hex2bin($key));
    }

    /**
     * The prime of a specifiedCurve prime-field must be an INTEGER; any other tag made setModulo() fail
     * with a TypeError instead of NoKeyLoadedException
     */
    public function testSpecifiedCurvePrimeNotInteger(): void
    {
        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load('-----BEGIN EC PRIVATE KEY-----
MIIBaAIBAQQgx5k+rLSICAsuTbMpnofMD7vREUIuozNyKvhp5Xhcyp2ggfowgfcC
AQEwLAYHKoZIzj0BAQQhAP////8AAAABAAAAAAAAAAAAAAAA////////////////
MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr
vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEE
axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54W
K84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8
YyVRAgEBoUQDQgAELw3f9ZZLOpEWTag6y8zEklit8Kru5PlNsqS0f9p/+/VEqrq5
6m8cK85MaP7owhxTU+NKDiNCQmAJbwCUUjpYWg==
-----END EC PRIVATE KEY-----');
    }

    /**
     * @return array<string, array{secp384r1|sect163r2}>
     */
    public static function curvesWithBasePointAtInfinity(): array
    {
        return [
            'prime' => [new secp384r1()],
            'binary' => [new sect163r2()],
        ];
    }

    #[DataProvider('curvesWithBasePointAtInfinity')]
    public function testBasePointAtInfinityIsRejected(Prime|Binary $curve): void
    {
        $length = 2 * $curve->getLengthInBytes() + 1;
        $params = PKCS1::saveParameters($curve, ['namedCurve' => false]);
        $params = ASN1::map(ASN1::decodeBER(ASN1::extractBER($params)), ECParameters::MAP)->toArray();
        $this->assertSame($length, strlen((string) $params['specifiedCurve']['base']));
        $params['specifiedCurve']['base'] = "\0";

        $this->expectException(UnexpectedValueException::class);
        PKCS1::load(ASN1::encodeDER($params, ECParameters::MAP));
    }

    public function testXMLBasePointAtInfinityIsRejected(): void
    {
        $key = EC::createKey('secp256r1')->getPublicKey()->toString('XML', ['namedCurve' => false]);
        $key = preg_replace('#<((?:\w+:)?Base)>[^<]+<#', '<$1>AA==<', $key, count: $count);
        $this->assertSame(1, $count);

        $this->expectException(UnexpectedValueException::class);
        XML::load($key);
    }

    public function testCompressedSecp224r1PublicKey(): void
    {
        // secp224r1's p - 1 is divisible by 2**96, so decompressing the point needs every step of Tonelli-Shanks
        $compressed = '-----BEGIN PUBLIC KEY-----
MDIwEAYHKoZIzj0CAQYFK4EEACEDHgAC0VSviOXAoUxmasP2QZGEiQNNVF+jd+Na
aMkYgg==
-----END PUBLIC KEY-----';
        $uncompressed = '-----BEGIN PUBLIC KEY-----
ME4wEAYHKoZIzj0CAQYFK4EEACEDOgAE0VSviOXAoUxmasP2QZGEiQNNVF+jd+Na
aMkYgqbX0GDi9J8M21Baumkt+KC+ipRcVVjLnWWSDVY=
-----END PUBLIC KEY-----';

        $key = PublicKeyLoader::load($compressed);
        $expected = PublicKeyLoader::load($uncompressed);
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertInstanceOf(PublicKey::class, $expected);
        $this->assertSame($expected->getEncodedCoordinates(), $key->getEncodedCoordinates());
    }

    /**
     * '0' is a valid password even though empty('0') is true
     */
    public function testZeroPassword(): void
    {
        $key = EC::createKey('Ed25519')->withPassword('0');

        $formats = ['PKCS8'];
        if (PHP_INT_SIZE === 8) {
            // 32-bit integers slow OpenSSH encrypted keys down too much
            $formats[] = 'OpenSSH';
        }
        foreach ($formats as $format) {
            // the OpenSSH format's default of 16 bcrypt rounds takes seconds, and the rounds don't matter here
            $encrypted = $key->toString($format, ['rounds' => 1]);
            $this->assertInstanceOf(PrivateKey::class, PublicKeyLoader::load($encrypted, '0'));
            $e = null;
            try {
                PublicKeyLoader::load($encrypted);
            } catch (\Exception $e) {
            }
            $this->assertInstanceOf(PasswordNeededException::class, $e, "The $format key was not encrypted");
        }

        try {
            $key->toString('libsodium');
            $this->fail('libsodium accepted a password even though it does not support encryption');
        } catch (InvalidArgumentException) {
        }

        $key = EC::loadPrivateKeyFormat('MontgomeryPrivate', pack('H*', '8426220e7a57dc8d685d3966e3a23600e32563ce6033e07d0c89dbb5bd296577'));
        try {
            $key->withPassword('0')->toString('MontgomeryPrivate');
            $this->fail('MontgomeryPrivate accepted a password even though it does not support encryption');
        } catch (InvalidArgumentException) {
        }
    }

    /**
     * Malformed keys must be rejected with an \Exception (the type callers catch),
     * never an uncaught \Error such as "Class not found" or "Cannot assign an empty string to a string offset".
     */
    #[DataProvider('malformedKeys')]
    public function testMalformedKeysThrowException(string $key): void
    {
        $this->expectException(\Exception::class);
        PublicKeyLoader::load($key);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function malformedKeys(): array
    {
        $ssh = static function (string $type, string $curve, string $point): string {
            $str = pack('N', strlen($type)) . $type . pack('N', strlen($curve)) . $curve . pack('N', strlen($point)) . $point;
            return "$type " . base64_encode($str);
        };
        $jwk = '{"kty":"OKP","crv":"Ed25519","x":""}';
        return [
            'openssh ecdsa unknown curve name' => [$ssh('ecdsa-sha2-nistp256', 'nope', "\4" . str_repeat("\1", 64))],
            'openssh ecdsa curve name with separators' => [$ssh('ecdsa-sha2-nistp256', '..\\x', "\4")],
            'jwk Ed25519 empty x' => ['{"keys":[' . $jwk . ']}'],
        ];
    }

    /**
     * The curve is y^2 = x^3 + x - 1 over a 664-bit field. OpenSSL rejects fields larger than 661 bits
     */
    public function testSpecifiedCurveFieldSizeLimit(): void
    {
        $this->expectException(ResourceLimitException::class);
        $this->expectExceptionMessage('Fields larger than 661 bits are not supported');
        EC::loadFormat('PKCS8', '-----BEGIN PUBLIC KEY-----
MIICnTCCAe4GByqGSM49AgEwggHhAgEBMF8GByqGSM49AQECVACAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAATCBqgRTAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAEEU4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAABIGnBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAECIQCAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAQIBAQOBqAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AQ==
-----END PUBLIC KEY-----');
    }

    /**
     * The curve is y^2 = x^3 + x - 1 over secp256r1's field. Per Hasse's theorem the order can be at most 257 bits
     *
     * https://en.wikipedia.org/wiki/Hasse%27s_theorem_on_elliptic_curves
     */
    public function testSpecifiedCurveOrderSizeLimit(): void
    {
        $key = EC::loadFormat('PKCS8', '-----BEGIN PUBLIC KEY-----
MIIBMzCB7AYHKoZIzj0CATCB4AIBATAsBgcqhkjOPQEBAiEA/////wAAAAEAAAAA
AAAAAAAAAAD///////////////8wRAQgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAEEIP////8AAAABAAAAAAAAAAAAAAAA///////////////+BEEEAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAQIhAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB
AgEBA0IABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
-----END PUBLIC KEY-----');
        $this->assertInstanceOf(PublicKey::class, $key);

        $this->expectException(ResourceLimitException::class);
        $this->expectExceptionMessage('The order cannot be more than one bit longer than the field');
        EC::loadFormat('PKCS8', '-----BEGIN PUBLIC KEY-----
MIIBMzCB7AYHKoZIzj0CATCB4AIBATAsBgcqhkjOPQEBAiEA/////wAAAAEAAAAA
AAAAAAAAAAD///////////////8wRAQgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAEEIP////8AAAABAAAAAAAAAAAAAAAA///////////////+BEEEAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAQIhAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB
AgEBA0IABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
-----END PUBLIC KEY-----');
    }

    /**
     * Data after the end of the key, per RFC 8709 § 4 and RFC 5656 § 3.1, should be rejected
     */
    public function testOpenSSHPublicKeyWithTrailingData(): void
    {
        $keys = [
            'ssh-ed25519' => 'AAAAC3NzaC1lZDI1NTE5AAAAID8L1grjX6aoEFXdLtj4FjwK43+unm/zHmzb97xkJyqe',
            'ecdsa-sha2-nistp256' => 'AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDpXnJRj3bMPA1YBOXGicAO/aE/8JccK6x+d+2gHh5WCc8wJWlcJuUB5nSxBwgcvX7VXnzdfd+UUKCO7JIT6kyk='
        ];
        foreach ($keys as $type => $key) {
            $this->assertInstanceOf(PublicKey::class, PublicKeyLoader::load("$type $key"));
            foreach (["\0", "\0\0\0\5extra"] as $suffix) {
                try {
                    PublicKeyLoader::load("$type " . base64_encode(base64_decode($key) . $suffix));
                    $this->fail("$type key with " . strlen($suffix) . ' bytes of trailing data should not have loaded');
                } catch (NoKeyLoadedException) {
                    $this->addToAssertionCount(1);
                }
            }
        }
    }

    /**
     * Per RFC 5656 § 3.1 the curve identifier needs to match the key type
     */
    public function testOpenSSHPublicKeyWithMismatchedCurve(): void
    {
        // ecdsa-sha2-nistp384 key
        $blob = base64_decode('AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAZeAlj0emsQdkRUlCFwjMqrJb17IjZl8JhrdwPVHkvMf3Nl5v+4MGfz8f/korDqIFdMkExJ1ODw4mRUwYXPp5AjYH3Snm6hWNjFZUQtBvNczMV8vAhG760isD3ksEctlw==');
        $key = PublicKeyLoader::load('ecdsa-sha2-nistp384 ' . base64_encode($blob));
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame('secp384r1', $key->getCurve());

        // change the key type to ecdsa-sha2-nistp256 but leave the curve as nistp384
        $blob = substr_replace($blob, '256', 20, 3);
        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load('ecdsa-sha2-nistp256 ' . base64_encode($blob));
    }

    public function testCreatedKeyHasNoComment(): void
    {
        $key = EC::createKey('Ed25519');
        $this->assertNull($key->getComment());
        $this->assertNull($key->getPublicKey()->getComment());
    }

    /**
     * Returns non-DER encodings of an ASN1 signature that BER decoders accept
     *
     * @return array<string, string>
     */
    private static function nonDERVariants(string $sig): array
    {
        // short form lengths are assumed
        $rLength = ord($sig[3]);
        $r = substr($sig, 4, $rLength);
        $rest = substr($sig, 4 + $rLength);
        return [
            'long form length' => "\x30\x81" . substr($sig, 1),
            'extra leading zero' => "\x30" . chr(ord($sig[1]) + 1) . "\x02" . chr($rLength + 1) . "\0" . $r . $rest,
            'trailing data' => $sig . "\0",
        ];
    }

    public function testNonDERSignaturesAreRejected(): void
    {
        $private = EC::createKey('nistp256');
        $public = $private->getPublicKey();
        $sig = $private->sign('zzz');
        foreach (['PHP', null] as $engine) {
            EC::forceEngine($engine);
            try {
                $this->assertTrue($public->verify('zzz', $sig));
                foreach (self::nonDERVariants($sig) as $name => $variant) {
                    $this->assertFalse($public->verify('zzz', $variant), $name . ' (' . ($engine ?? 'default') . ')');
                }
            } finally {
                EC::forceEngine();
            }
        }
    }
}
