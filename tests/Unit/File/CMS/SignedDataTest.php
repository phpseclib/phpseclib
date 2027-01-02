<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\File\CMS;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\RSA;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Element;
use phpseclib4\File\ASN1\Maps;
use phpseclib4\File\ASN1\Types\{Choice, OID};
use phpseclib4\File\CMS;
use phpseclib4\File\CMS\SignedData;
use phpseclib4\File\CMS\SignedData\Signer;
use phpseclib4\File\CRL;
use phpseclib4\File\PFX;
use phpseclib4\File\X509;
use phpseclib4\Math\BigInteger;
use phpseclib4\Exception\ExcessivelyDeepDataException;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Tests\PhpseclibTestCase;

use function chr;
use function count;
use function file_get_contents;
use function file_put_contents;
use function fopen;
use function function_exists;
use function fwrite;
use function hash;
use function hex2bin;
use function openssl_cms_verify;
use function openssl_error_string;
use function ord;
use function rewind;
use function strlen;
use function strpos;

final class SignedDataTest extends PhpseclibTestCase
{
    public function testSMIMECapabilities(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIIFmAYJKoZIhvcNAQcCoIIFiTCCBYUCAQExDTALBglghkgBZQMEAgEwCwYJKoZI
hvcNAQcBoIIDIjCCAx4wggHRoAMCAQICFEqEwHgUhgvn+HxPMOmo094oXmy2MEIG
CSqGSIb3DQEBCjA1oA0wCwYJYIZIAWUDBAIBoRowGAYJKoZIhvcNAQEIMAsGCWCG
SAFlAwQCAaIDAgEgowMCAQEwFDESMBAGA1UECgwJcGhwc2VjbGliMB4XDTI1MTIy
NDIxMDYxNloXDTI2MTIyNDIxMDYxNlowFDESMBAGA1UECgwJcGhwc2VjbGliMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlGi2OtxhNCyzGZcjUuydfjsy
d+T9wQBlLQsEf0rHrKIqFZvZAgGAqyY12qCR9pg28nuRYtlnQ+2haMDZDcCBHTRg
RFy0c/AhyUDLAz6a++tKJ3bVmUWQGfoIp0/hxu2EqRA+GWBCoN7d8+arH/3Spfg8
I9ImmftqElMAF6Tj2h4bGFTM04zKncK9KzTI79t/H/6NEZZGaAaCNZc1y5Tmb+j3
zuqnbtGTSR654u2m2kTMOnZrPKO/SiqcMgxDkxlom77OG83J3NvZiWnEyQ3w8P4A
M/UhZizkNpxryckf99ddO7K7bdJKWBXfzX3RTr7rabDkAxqoefEh/sDgp2PCnQID
AQABMEIGCSqGSIb3DQEBCjA1oA0wCwYJYIZIAWUDBAIBoRowGAYJKoZIhvcNAQEI
MAsGCWCGSAFlAwQCAaIDAgEgowMCAQEDggEBAANwXpYkoyCWY9r2zVukItxE90J1
JE5Xo4aGevttEKSpUa3HDM3TKMfsLozk1PZbnEAeB4OcROYXuwL3AcqO4BDCLhBE
mSOSao19n6f1zpocKj4gz3yB5NoJrLA1aigZn4xwcu8MrC0l4lCnRZ2p/Ada5cTL
X+FCSiGUYZ/YiyKol9pcmou24C3Ven8VBbGoqWjQkNDEkKXhvwf+xvgdRFlVIVeg
jQDBR+/kHUugxDHNy6+ohX+3qpzRu5PZ6rZrINjVdNOuGkQwOSQ2dkUY3Hoom96o
0Finww4o81WN2eWmKGHk+K3cUlIl49WWIU2sYfO4WUiV6JCXVHP84q5PI1gxggI8
MIICOAIBATAsMBQxEjAQBgNVBAoMCXBocHNlY2xpYgIUSoTAeBSGC+f4fE8w6ajT
3ihebLYwCwYJYIZIAWUDBAIBoIHkMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEw
HAYJKoZIhvcNAQkFMQ8XDTI1MTIyNDIxMDc0OFowLwYJKoZIhvcNAQkEMSIEILpv
HE/4wsEEplUEfTyrPUDWl4FW9MOJQslIs9k7o2cuMHkGCSqGSIb3DQEJDzFsMGow
CwYJYIZIAWUDBAEqMAsGCWCGSAFlAwQBFjALBglghkgBZQMEAQIwCgYIKoZIhvcN
AwcwDgYIKoZIhvcNAwICAgCAMA0GCCqGSIb3DQMCAgFAMAcGBSsOAwIHMA0GCCqG
SIb3DQMCAgEoMA0GCSqGSIb3DQEBAQUABIIBAJK+lppTBje8/2Nr7LZoSXrcXhfO
1hQomL08Bp3m6miHoRmwuwWSZsOGOYBmAHzKnaLLvnIMAKfOi6Gv+4LRna3Zyynd
9wxNEXnx8vQf8Wyj7TBziEHXT78xDPckAdAr6DEIRqw6RrMYaMUeKGJde2DAzp6z
JD3rCxBtB8YZeQ9jKdbNh0PLfHUnrQkv+OOJM04HI4qRepTOAGrBlbCSnQdSheqI
M0OBYZe9ntgapIKsumKkfhOzo65F41fsyi2n6U8gLE0m6QYy+bMI0ElWXfjDA5eT
2kPMf5mvGDoVHc4xL+HZrNfFCPxneRBsB6fhZHfhKBp5E3yhDKStGe2O1Vs=
-----END CMS-----');
        $cms->toArray();
        // TODO: make SignedData::load() accept this array
        $this->assertCount(8, $cms->getSigners()[0]->getSignedAttr('pkcs-9-at-smimeCapabilities')[0]);
    }

    public function testAlgorithmChange(): void
    {
        $cms = CMS::load('-----BEGIN CMS-----
MIIFmAYJKoZIhvcNAQcCoIIFiTCCBYUCAQExDTALBglghkgBZQMEAgEwCwYJKoZI
hvcNAQcBoIIDIjCCAx4wggHRoAMCAQICFEqEwHgUhgvn+HxPMOmo094oXmy2MEIG
CSqGSIb3DQEBCjA1oA0wCwYJYIZIAWUDBAIBoRowGAYJKoZIhvcNAQEIMAsGCWCG
SAFlAwQCAaIDAgEgowMCAQEwFDESMBAGA1UECgwJcGhwc2VjbGliMB4XDTI1MTIy
NDIxMDYxNloXDTI2MTIyNDIxMDYxNlowFDESMBAGA1UECgwJcGhwc2VjbGliMIIB
IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlGi2OtxhNCyzGZcjUuydfjsy
d+T9wQBlLQsEf0rHrKIqFZvZAgGAqyY12qCR9pg28nuRYtlnQ+2haMDZDcCBHTRg
RFy0c/AhyUDLAz6a++tKJ3bVmUWQGfoIp0/hxu2EqRA+GWBCoN7d8+arH/3Spfg8
I9ImmftqElMAF6Tj2h4bGFTM04zKncK9KzTI79t/H/6NEZZGaAaCNZc1y5Tmb+j3
zuqnbtGTSR654u2m2kTMOnZrPKO/SiqcMgxDkxlom77OG83J3NvZiWnEyQ3w8P4A
M/UhZizkNpxryckf99ddO7K7bdJKWBXfzX3RTr7rabDkAxqoefEh/sDgp2PCnQID
AQABMEIGCSqGSIb3DQEBCjA1oA0wCwYJYIZIAWUDBAIBoRowGAYJKoZIhvcNAQEI
MAsGCWCGSAFlAwQCAaIDAgEgowMCAQEDggEBAANwXpYkoyCWY9r2zVukItxE90J1
JE5Xo4aGevttEKSpUa3HDM3TKMfsLozk1PZbnEAeB4OcROYXuwL3AcqO4BDCLhBE
mSOSao19n6f1zpocKj4gz3yB5NoJrLA1aigZn4xwcu8MrC0l4lCnRZ2p/Ada5cTL
X+FCSiGUYZ/YiyKol9pcmou24C3Ven8VBbGoqWjQkNDEkKXhvwf+xvgdRFlVIVeg
jQDBR+/kHUugxDHNy6+ohX+3qpzRu5PZ6rZrINjVdNOuGkQwOSQ2dkUY3Hoom96o
0Finww4o81WN2eWmKGHk+K3cUlIl49WWIU2sYfO4WUiV6JCXVHP84q5PI1gxggI8
MIICOAIBATAsMBQxEjAQBgNVBAoMCXBocHNlY2xpYgIUSoTAeBSGC+f4fE8w6ajT
3ihebLYwCwYJYIZIAWUDBAIBoIHkMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEw
HAYJKoZIhvcNAQkFMQ8XDTI1MTIyNDIxMDc0OFowLwYJKoZIhvcNAQkEMSIEILpv
HE/4wsEEplUEfTyrPUDWl4FW9MOJQslIs9k7o2cuMHkGCSqGSIb3DQEJDzFsMGow
CwYJYIZIAWUDBAEqMAsGCWCGSAFlAwQBFjALBglghkgBZQMEAQIwCgYIKoZIhvcN
AwcwDgYIKoZIhvcNAwICAgCAMA0GCCqGSIb3DQMCAgFAMAcGBSsOAwIHMA0GCCqG
SIb3DQMCAgEoMA0GCSqGSIb3DQEBAQUABIIBAJK+lppTBje8/2Nr7LZoSXrcXhfO
1hQomL08Bp3m6miHoRmwuwWSZsOGOYBmAHzKnaLLvnIMAKfOi6Gv+4LRna3Zyynd
9wxNEXnx8vQf8Wyj7TBziEHXT78xDPckAdAr6DEIRqw6RrMYaMUeKGJde2DAzp6z
JD3rCxBtB8YZeQ9jKdbNh0PLfHUnrQkv+OOJM04HI4qRepTOAGrBlbCSnQdSheqI
M0OBYZe9ntgapIKsumKkfhOzo65F41fsyi2n6U8gLE0m6QYy+bMI0ElWXfjDA5eT
2kPMf5mvGDoVHc4xL+HZrNfFCPxneRBsB6fhZHfhKBp5E3yhDKStGe2O1Vs=
-----END CMS-----');
        $ref = &$cms['content']['signerInfos'][0]['signedAttrs'][3]['value'][0];
        for ($i = 0; $i < count($ref); $i++) {
            $ref[$i]['algorithm'] = new ASN1\Types\OID('aes192-CBC-PAD');
            unset($ref[$i]['parameters']);
        }
        $new = CMS::load("$cms");
        $attr = $new->getSigners()[0]->getSignedAttr('pkcs-9-at-smimeCapabilities')[0];
        foreach ($attr as $algo) {
            $this->assertSame('aes192-CBC-PAD', (string) $algo['algorithm']);
        }
    }

    public function testValidateSignature(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/FE.pdf.p7m'));
        // if we didn't pass false to validateSignature() it'd test to see if the cert it found was signed
        // by a CA cert (or that it *was* a CA cert)
        $this->assertTrue($cms->validateSignature(false));
    }

    /**
     * ESSCertIDv2's issuerSerial is OPTIONAL and OpenSSL's TSA never sets it
     */
    #[Group('github2178')]
    public function testValidateSignatureESSCertIDv2WithoutIssuerSerial(): void
    {
        // openssl ts -reply -config tsa.cnf -section tsa_config -queryfile req.tsq -out resp.tsr
        // openssl ts -reply -in resp.tsr -token_out -out token.der
        $cms = CMS::load('-----BEGIN CMS-----
MIIFsAYJKoZIhvcNAQcCoIIFoTCCBZ0CAQMxDzANBglghkgBZQMEAgEFADBuBgsq
hkiG9w0BCRABBKBfBF0wWwIBAQYEKgMEATAxMA0GCWCGSAFlAwQCAQUABCBYkbW1
ItXfCG0P8LEQ+9nSG7T8cWOvNNCChqLoRva+AwIBAhgPMjAyNjEwMDMwNjQ3NDJa
AgkAsz5zxmWqHkugggMTMIIDDzCCAfegAwIBAgIUT/SnnktA+R8CmW2qv76SSt9o
ld8wDQYJKoZIhvcNAQELBQAwFDESMBAGA1UEAwwJUmVwcm8gVFNBMCAXDTI2MTAw
MzA2NDc0MloYDzIxMjYwOTA5MDY0NzQyWjAUMRIwEAYDVQQDDAlSZXBybyBUU0Ew
ggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCr+3DgIwyukYsD2cFvTNIJ
JYgiVWps1J3eu+BXPufahMuKwUiErcn5SzKpeUQVIYSVrOOYPnYu6BuFyYuT0PfA
FC/+NeFO+VAV8wnTQxYYub9udtJ5nYz5+626DM9r3PaPxl1pCI4d7Zz04vpFyqoz
qCIWF0sp+XhyNTbvV8v8rRfwOEJupOnQIHLTlIurc6nOhs980YF1AjrG3qvUMKlS
GyiuEWqAw8OH10ZAsI0L0s3eN0j8WE7eKSoPnnwkILsaczafh/H3jUVPOO9DGv46
6tDCo4Vs14bhfCbB0M5Nv42bEcQJw9QQv4UrJYd9DILiNjy95pAYH0mD1i2ABjkx
AgMBAAGjVzBVMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBYGA1UdJQEB
/wQMMAoGCCsGAQUFBwMIMB0GA1UdDgQWBBSEUAtMXpVKclNwk5u4AXCIZ2AdvTAN
BgkqhkiG9w0BAQsFAAOCAQEANFa/DKeR/zUP6E2CiGQeCTwI93ahbfdluYmWakwX
Pob4fRRfUs28qV8UudLNOQhFTemqr72mvuk/STnEHZD6+4yUEspYpOfav6mZoxj2
33y8/Uqr7xephZP6vhFnoRZ2/JaJ3/csEjbZaMoknVFUFqD6rqZ2JkmiUxuCzEDe
XFUHWEBL+1jVqPRHg6DNfx0BYsQWE/2A9mENJLIaYqUuPy8s4U3CRPCf48suAOn9
xXNrPH0bOmvDMjylcV1St70qNcfbDG/vp6DGLQAJvdEeQYbfaEYdjd8bhoEVteI+
P3zydz3DyKqZtLMWTACXOM6iqSQ+VGrDah9YnQ4JubFClzGCAf4wggH6AgEBMCww
FDESMBAGA1UEAwwJUmVwcm8gVFNBAhRP9KeeS0D5HwKZbaq/vpJK32iV3zANBglg
hkgBZQMEAgEFAKCBpDAaBgkqhkiG9w0BCQMxDQYLKoZIhvcNAQkQAQQwHAYJKoZI
hvcNAQkFMQ8XDTI2MTAwMzA2NDc0MlowLwYJKoZIhvcNAQkEMSIEICXmSTfMMogG
lKGXyNzjS3712he9X17Rf13WAugBAweNMDcGCyqGSIb3DQEJEAIvMSgwJjAkMCIE
IJp3xhM9G4AAicwHtOU0qOMP5ztT5eArDVDalIFMS5kPMA0GCSqGSIb3DQEBAQUA
BIIBAKiDDyHzQ8QtSB2nySVSScEkvGnnX9G7gc9aRHnhiWzqpuf0sdxTPRX7yYSS
tkSHkfCOfqikpVrCrb2s6UR2wJ45e+CM+c1FuuVs1J7NxOnNQaNhaWR/dCz1AfBK
QkqScXPpkyKNLXPfHxk851yiahQZkYUHsWyz499QvI7XWwxnsgq/6zfczGa89GrK
sJ1CVHXXcQAQsHj1zfQBFkYGYKS5exxUW1otQGPZDJIZjE0LdHWza7FcC6ycPS2x
vS8KiSj0cOaPyM118NTr+eo2GCXldx0y6O+yarGeOrjVLfRYwsogFU2CVeV4cM/R
M5zf67ZD/aMKjGQWlD8lZla4WMw=
-----END CMS-----');
        $this->assertTrue($cms->validateSignature(false));
    }

    public function testDetachedSigWithTwoDetachedCerts(): void
    {
        // openssl cms -sign -in test.txt -out cms-signed.pem -outform PEM -signer small.pub -inkey small.priv -md sha1 -signer small2.pub -inkey small2.priv -md sha1 -nocerts -nosmimecap
        $cms = CMS::load('-----BEGIN CMS-----
MIIB+AYJKoZIhvcNAQcCoIIB6TCCAeUCAQExCTAHBgUrDgMCGjALBgkqhkiG9w0B
BwExggHGMIHgAgEBMC4wFjEUMBIGA1UECgwLcGhwc2VjbGliIEECFGxZKrSPvkiI
Lahro1u4RUUwOdgxMAcGBSsOAwIaoF0wGAYJKoZIhvcNAQkDMQsGCSqGSIb3DQEH
ATAcBgkqhkiG9w0BCQUxDxcNMjUxMjMxMDIxMzQ1WjAjBgkqhkiG9w0BCQQxFgQU
0hYWktbKp2OWDBMRzMfrQ0gwHv4wCQYHKoZIzj0EAQQ4MDYCGQCGTfe/yNU8/gYz
G8lYgecLV1tQWa3IISECGQD0qfIIKVqlnR0/hdxuv2mSjO9gAz0YjykwgeACAQEw
LjAWMRQwEgYDVQQKDAtwaHBzZWNsaWIgQgIUW9t6BBtN4h8QFmRBnufZyOMW5Yow
BwYFKw4DAhqgXTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqGSIb3DQEJ
BTEPFw0yNTEyMzEwMjEzNDVaMCMGCSqGSIb3DQEJBDEWBBTSFhaS1sqnY5YMExHM
x+tDSDAe/jAJBgcqhkjOPQQBBDgwNgIZAPfgyQHK5WcUjhJmNQIe/nIonN5gtg2C
YwIZAI+8GOohj7FHDMbR3M537Mlen8hFP9LwfQ==
-----END CMS-----');
        $cms->addCertificate(X509::load('-----BEGIN CERTIFICATE-----
MIIBLDCCASCgAwIBAgIUbFkqtI++SIgtqGujW7hFRTA52DEwAwYBADAWMRQwEgYD
VQQKDAtwaHBzZWNsaWIgQTAeFw0yNTEyMzEwMjAxMTRaFw0yNjEyMzEwMjAxMTRa
MBYxFDASBgNVBAoMC3BocHNlY2xpYiBBMEkwEwYHKoZIzj0CAQYIKoZIzj0DAQED
MgAEyR5pmecqhmsF2kTe9YfHUO0ahwP4qa24b61pZTwMtcnm/Znb92PinY7lHhLZ
kMqIo2MwYTAOBgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4E
FgQUWlpOWvb/vvPuZRS8dUa/hTmmdiwwHwYDVR0jBBgwFoAUWlpOWvb/vvPuZRS8
dUa/hTmmdiwwAwYBAAMBAA==
-----END CERTIFICATE-----'));
        $cms->addCertificate(X509::load('-----BEGIN CERTIFICATE-----
MIIBLDCCASCgAwIBAgIUW9t6BBtN4h8QFmRBnufZyOMW5YowAwYBADAWMRQwEgYD
VQQKDAtwaHBzZWNsaWIgQjAeFw0yNTEyMzEwMjEyNDdaFw0yNjEyMzEwMjEyNDda
MBYxFDASBgNVBAoMC3BocHNlY2xpYiBCMEkwEwYHKoZIzj0CAQYIKoZIzj0DAQED
MgAEzlqE9I12rZWDf0xAhvqsrU8YmAExbdGjM6HB3yrcKsiAXwAYUeYe6g9gzBRn
39Mto2MwYTAOBgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4E
FgQUtCvFSvWQQvGqBHJUybcPA9iklr0wHwYDVR0jBBgwFoAUtCvFSvWQQvGqBHJU
ybcPA9iklr0wAwYBAAMBAA==
-----END CERTIFICATE-----'));
        $cms->attach("hello, world!\r\n");
        $this->assertTrue($cms->validateSignature(false));
    }

    public function testX509Match(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/FE.pdf.p7m'));
        $temp = new X509();
        $cms['content']['certificates'][0]['certificate'] = $temp;
        $cms = (string) $cms;
        $cms = CMS::load($cms);
        $this->assertSame("$temp", (string) $cms['content']['certificates'][0]['certificate']);
    }

    public function testPostalAddress(): void
    {
        $cms = new SignedData('hello, world!');
        $x509 = new X509();
        $x509->addDNProp('id-at-postalAddress', [
            'John Doe',
            '111 Anywhere St',
            'Anytown, TX, USA',
        ]);
        $cms->addSigner($x509);
        $cms = CMS::load("$cms");
        $issuer = $cms->toArray()['content']['signerInfos'][0]['sid']['issuerAndSerialNumber']['issuer'];
        $this->assertEquals(
            [
                ['utf8String' => 'John Doe'],
                ['utf8String' => '111 Anywhere St'],
                ['utf8String' => 'Anytown, TX, USA'],
            ],
            $issuer['rdnSequence'][0][0]['value']
        );
    }

    public function testSubjectKeyID(): void
    {
        $expected = 'zzz';
        $cms = new SignedData('hello, world!');
        $x509 = new X509();
        $x509->setSubjectKeyIdentifier($expected);
        $x509->setDN('O=test');
        $cms->addSigner($x509, CMS::KEY_ID);

        $cms = CMS::load("$cms");
        $this->assertEquals($expected, $cms->getSigners()[0]['sid']['subjectKeyIdentifier']);
    }

    #[Group('github2605')]
    public function testValidateSignatureWithSubjectKeyID(): void
    {
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->setSubjectKeyIdentifier('zzz');
        $x509->setExtension('id-ce-keyUsage', ['digitalSignature']);
        $private->sign($x509);

        $cms = new SignedData('hello, world!');
        $private->sign($cms->addSigner($x509, CMS::KEY_ID));

        $cms = CMS::load("$cms");
        $this->assertInstanceOf(SignedData::class, $cms);
        $this->assertSame("$x509", (string) $cms->getSigners()[0]->getCertificate());
        $this->assertTrue($cms->validateSignature(false));
    }

    public function testUnknownSignedAttrAddition(): void
    {
        $cms = new SignedData('hello, world!');
        $x509 = new X509();
        $x509->setDN('O=phpseclib test');
        $signer = $cms->addESSSigner($x509);
        $expected = 'blah blah';
        $signer['signedAttrs'][] = [
            'type' => '2.9999',
            'value' => [$expected]
        ];

        $actual = (string) $cms['content']['signerInfos'][0]['signedAttrs'][0]['value'][0];
        $this->assertSame($expected, $actual);
    }

    public function testAddESSSigner(): void
    {
        $cms = new SignedData('hello, world!');
        $x509 = new X509();
        $x509->setDN('O=phpseclib test');
        $signer = $cms->addESSSigner($x509);

        $certHash = $signer->getSignedAttr('id-aa-signingCertificateV2')[0]['certs'][0]['certHash'];
        $this->assertSame(hash('sha256', $x509->getEncoded(), true), (string) $certHash);
    }

    public function testCalculateVersionWithCRL(): void
    {
        $cms = new SignedData('hello, world!');
        $cms->addCRL(new CRL());
        $cms->addSigner(new X509());

        $this->assertSame('v1', (string) $cms['content']['version']);
    }

    public function testOpenSSLEquivalncy(): void
    {
        if (!function_exists('openssl_cms_verify')) {
            self::markTestSkipped('openssl_cms_verify() not available');
        }
        $private = EC::createKey('nistp256');

        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib CA');
        $x509->makeCA();
        $private->sign($x509);

        X509::addCA("$x509");

        $ca = new PFX();
        $ca->add($x509);
        $ca->add($private);

        $private = EC::createKey('nistp256');

        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib cert');
        $x509->setExtension('id-ce-keyUsage', ['digitalSignature']);
        $ca->sign($x509);

        $cms = new SignedData('...');
        $signer = $cms->addSigner($x509);
        $private->sign($signer);

        $cmsFilename = $this->createTempFile();
        $caFilename = $this->createTempFile();
        file_put_contents($cmsFilename, "$cms");
        file_put_contents($caFilename, (string) $ca->getCertificates()[0]);

        $result = openssl_cms_verify(
            input_filename: $cmsFilename,
            ca_info: [$caFilename],
            encoding: OPENSSL_ENCODING_PEM
        );

        $this->assertTrue($result, 'openssl_cms_verify() was unable to verify signature: ' . openssl_error_string() . "\n$cms\n" . $ca->getCertificates()[0] . "\n");

        X509::clearCAStore();
    }

    /**
     * Some signers (eg. BouncyCastle based ones) use id-ecPublicKey as the SignerInfo
     * signatureAlgorithm, with the hash given separately in digestAlgorithm.
     */
    public function testECDSAWithIdEcPublicKeySignatureAlgorithm(): void
    {
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->makeCA();
        $private->sign($x509);

        $cms = new SignedData('hello, world!');
        $signer = $cms->addSigner($x509);
        $private->sign($signer);

        $cms = CMS::load("$cms");
        $cms['content']['signerInfos'][0]['signatureAlgorithm']['algorithm'] = new ASN1\Types\OID('id-ecPublicKey');
        $cms = CMS::load("$cms");

        $this->assertSame('id-ecPublicKey', (string) $cms['content']['signerInfos'][0]['signatureAlgorithm']['algorithm']);
        $this->assertTrue($cms->validateSignature(false));

        $signature = (string) $cms['content']['signerInfos'][0]['signature'];
        $signature[20] = chr(ord($signature[20]) ^ 0xff);
        $cms['content']['signerInfos'][0]['signature'] = new ASN1\Types\OctetString($signature);
        $cms = CMS::load("$cms");

        $this->assertFalse($cms->validateSignature(false));
    }

    public function testNewSecondSigner(): void
    {
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->makeCA();
        $private->sign($x509);

        $pfx = new PFX();
        $pfx->add($x509);
        $pfx->add($private);

        $cms = CMS::load(file_get_contents(__DIR__ . '/FE.pdf.p7m'));
        $signer = $cms->getSigners()[0];
        $pfx->sign($signer);

        $this->assertTrue($signer->validateSignature(false));
        $this->assertTrue($cms->validateSignature(false));

        $cms = CMS::load("$cms");
        $signer = $cms->getSigners()[0];

        $this->assertTrue($signer->validateSignature(false));
        $this->assertTrue($cms->validateSignature(false));
    }

    public function testSignatureCopying(): void
    {
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib 1');
        $x509->makeCA();
        $private->sign($x509);
        $pfx = new PFX();
        $pfx->add($private);
        $pfx->add($x509);

        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib 2');
        $x509->makeCA();
        $private->sign($x509);
        $pfx2 = new PFX();
        $pfx2->add($private);
        $pfx2->add($x509);

        $cms = new SignedData('zzz');
        $pfx->sign($cms);

        $cms2 = new SignedData('zzz');
        $pfx2->sign($cms2);

        $cms->addSignature($cms2->getSigners()[0]);

        $this->assertTrue($cms->validateSignature(false));

        $cms = CMS::load("$cms");

        $this->assertTrue($cms->validateSignature(false));
    }

    public function testCopySigningX509AttributesPreservesOtherCertificateChoice(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/FE.pdf.p7m'));
        $signer = $cms->getSigners()[0];
        $certificate = $signer->getCertificate();
        $this->assertNotNull($certificate);

        $cms['content']['certificates'][] = new Choice('other', [
            'otherCertFormat' => new OID('1.2.3'),
            'otherCert' => new Element("\x05\x00"),
        ]);

        $signer->copySigningX509Attributes($certificate);

        $this->assertSame('other', $cms['content']['certificates'][1]->index);
    }

    public function testDetachedSigCreation(): void
    {
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib 1');
        $x509->makeCA();
        $private->sign($x509);
        $pfx = new PFX();
        $pfx->add($private);
        $pfx->add($x509);

        $fp = fopen(__DIR__ . '/test.pdf', 'r');

        $cms = new SignedData($fp);
        $pfx->sign($cms);

        $cms = CMS::load("$cms");
        $cms->attach($fp);
        $this->assertTrue($cms->validateSignature(false));
    }

    /**
     * An attached signature passed off as the detached signature of some other file shouldn't validate that file
     */
    public function testAttachingStreamToAttachedSignature(): void
    {
        [$private, $x509] = self::createSigningKey();
        $cms = new SignedData('signed document');
        $private->sign($cms->addSigner($x509));
        $cms = "$cms";

        $other = CMS::load($cms);
        $other->attach(self::createStream('some other file'));
        $this->assertFalse($other->validateSignature(false));

        $same = CMS::load($cms);
        $same->attach(self::createStream('signed document'));
        $this->assertTrue($same->validateSignature(false));
    }

    public function testDetachedSigWithoutSignedAttrs(): void
    {
        [$private, $x509] = self::createSigningKey();
        $cms = new SignedData(self::createStream('signed document'));
        $signer = $cms->addSigner($x509);
        $signer['signedAttrs'] = [];
        $private->sign($signer);
        $cms = "$cms";

        $same = CMS::load($cms);
        $same->attach(self::createStream('signed document'));
        $this->assertTrue($same->validateSignature(false));

        $other = CMS::load($cms);
        $other->attach(self::createStream('some other file'));
        $this->assertFalse($other->validateSignature(false));
    }

    /**
     * @return array{EC\PrivateKey, X509}
     */
    private static function createSigningKey(): array
    {
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib');
        $x509->makeCA();
        $private->sign($x509);
        return [$private, $x509];
    }

    /**
     * @return resource
     */
    private static function createStream(string $data): mixed
    {
        $fp = fopen('php://memory', 'r+');
        fwrite($fp, $data);
        rewind($fp);
        return $fp;
    }

    public function testTwoNewSigners(): void
    {
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib test');
        $x509->makeCA();
        $private->sign($x509);
        $pfx = new PFX();
        $pfx->add($private);
        $pfx->add($x509);

        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz, CN=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, OU=xxxxxxxxxxxxxxxxxxxxxxxxxxx');
        $x509->makeCA();
        $private->sign($x509);
        $pfx2 = new PFX();
        $pfx2->add($private);
        $pfx2->add($x509);

        $cms = new CMS\SignedData('zzz');
        $pfx2->sign($cms);
        $pfx->sign($cms);

        $cms = CMS::load("$cms");
        $signers = $cms->getSigners();
        $this->assertNotEquals($signers[0]->getCertificate()->getIssuerDN(), $signers[1]->getCertificate()->getIssuerDN());
    }

    public function testToArrayWithSigners(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/FE.pdf.p7m'));
        $digestAlgo = $cms->toArray()['content']['signerInfos'][0]['digestAlgorithm'];
        $this->assertArrayHasKey('algorithm', $digestAlgo);
    }

    public function testSigningWithCertWithoutKeyUsage(): void
    {
        $private = EC::createKey('nistp256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $private->sign($x509);

        $pfx = new PFX();
        $pfx->add($private);
        $pfx->add($x509);

        $cms = new CMS\SignedData('hello, world!');
        $pfx->sign($cms);

        X509::ignoreKeyUsage();
        $this->assertTrue($cms->validateSignature(false));
        X509::checkKeyUsage();
    }

    public function testSigningWithPrivateKey(): void
    {
        $private = EC::createKey('secp256k1');
        $cms = new CMS\SignedData('hello world!');
        $private->sign($cms);
        $this->assertNotEmpty("$cms");
        $cert = $cms->getSigners()[0]->getCertificate();
        $this->assertTrue($cert->validateSignature(false));
    }

    public function testCacheInvalidation(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/FE.pdf.p7m'));
        $this->assertTrue($cms->hasEncoded());
        // if you try to access $cms['content']['signerInfos'][0] after changing some subvalue within it
        // the __get() magic method of SignedData will recompile, hence why we assign $signer by reference
        $signer = &$cms['content']['signerInfos'][0];
        $signer['sid']['issuerAndSerialNumber']['issuer']['rdnSequence'][0][0]['value'] = 'ZZZZ';
        $this->assertinstanceOf(Signer::class, $signer);
        $this->assertFalse($signer->hasEncoded());
        $this->assertFalse($cms->hasEncoded());
        // the __toString() magic method of SignedData also forces a recompile
        "$cms";
        $this->assertTrue($signer->hasEncoded());
        $this->assertTrue($cms->hasEncoded());
    }

    #[Group('github2178')]
    public function testNoSignatureValidation(): void
    {
        $cms = new CMS\SignedData('');
        $this->assertFalse($cms->validateSignature(false));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function contentTypes(): array
    {
        return [
            'signedData' => ['2a864886f70d010702'],
            'envelopedData' => ['2a864886f70d010703'],
            'digestedData' => ['2a864886f70d010705'],
            'encryptedData' => ['2a864886f70d010706'],
            'compressedData' => ['2a864886f70d0109100109'],
        ];
    }

    /**
     * ContentInfo { contentType, [0] EXPLICIT INTEGER 5 }: the loaders read ->value of the
     * content, which only a raw Element has (a warning, then decodeBER(null): a TypeError)
     */
    #[DataProvider('contentTypes')]
    public function testPrimitiveContentIsRejected(string $oid): void
    {
        $body = "\x06" . chr(strlen($oid) / 2) . hex2bin($oid) . hex2bin('a003020105');
        try {
            CMS::load("\x30" . ASN1::encodeLength(strlen($body)) . $body, ASN1::FORMAT_DER);
            $this->fail('the ContentInfo was accepted');
        } catch (UnexpectedValueException) {
        }
        // a failed load must not leave the global cache invalidation turned off
        $this->assertTrue(ASN1::invalidateCache());
    }

    public function testSigningCertificateAttributeThatIsNotASequence(): void
    {
        // FE.pdf.p7m with the signingCertificateV2 value's SEQUENCE tag changed to INTEGER:
        // "Undefined property: Integer::$value", then decodeBER(null)
        $p7m = file_get_contents(__DIR__ . '/FE.pdf.p7m');
        $this->assertIsString($p7m);
        $i = strpos($p7m, hex2bin('060b2a864886f70d010910022f'));
        $this->assertIsInt($i);
        $i += 13;
        $i += ord($p7m[$i + 1]) < 0x80 ? 2 : 2 + (ord($p7m[$i + 1]) & 0x7f);
        $this->assertSame("\x30", $p7m[$i]);
        $p7m[$i] = "\x02";
        $cms = CMS::load($p7m);
        try {
            foreach ($cms->getSigners() as $signer) {
                $signer->toArray();
            }
            $this->fail('the attribute was accepted');
        } catch (UnexpectedValueException) {
        }
        // a failed decode must not leave the global cache invalidation turned off
        $this->assertTrue(ASN1::invalidateCache());
    }

    #[Group('github2289')]
    public function testRSASignerWithSHA512tAndSHA3(): void
    {
        $private = RSA::createKey(1024);
        foreach ([[RSA::SIGNATURE_PKCS1, 'sha512/256'], [RSA::SIGNATURE_PSS, 'sha3/256']] as [$padding, $hash]) {
            $key = $private->withPadding($padding)->withHash($hash)->withMGFHash($hash);
            $x509 = new X509($key->getPublicKey());
            $x509->setDN('O=phpseclib demo');
            $x509->makeCA();
            $key->sign($x509);

            $cms = new SignedData('zzz');
            $key->sign($cms->addSigner($x509));

            $cms = CMS::load("$cms");
            $this->assertSame('id-' . $hash, (string) $cms->getSigners()[0]['digestAlgorithm']['algorithm']);
            $this->assertTrue($cms->validateSignature(false), $hash);
        }
    }

    public function testToArrayConvertsTheCertificates(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/cms.pem'));
        $certificate = $cms->toArray(true)['content']['certificates'][0]['certificate'];
        $this->assertSame((string) $cms['content']['certificates'][0]['certificate'], $certificate);
    }

    /**
     * RFC 5652 requires the content-type attribute when there are signed attributes and requires it to match
     * eContentType
     */
    public function testContentTypeAttribute(): void
    {
        [$private, $x509] = self::createSigningKey();

        $cms = new SignedData('signed document');
        $private->sign($cms->addSigner($x509));
        $this->assertTrue(CMS::load("$cms")->validateSignature(false));

        $cms = new SignedData('signed document');
        $signer = $cms->addSigner($x509);
        $signer->setSignedAttr('id-contentType', new OID('1.2.840.113549.1.7.2')); // id-signedData
        $private->sign($signer);
        $this->assertFalse(CMS::load("$cms")->validateSignature(false));

        $cms = new SignedData('signed document');
        $signer = $cms->addSigner($x509);
        $attrs = [];
        foreach ($signer['signedAttrs'] as $attr) {
            if ((string) $attr['type'] !== 'id-contentType') {
                $attrs[] = $attr;
            }
        }
        $signer['signedAttrs'] = $attrs;
        $private->sign($signer);
        $this->assertFalse(CMS::load("$cms")->validateSignature(false));
    }

    /**
     * RFC 6211 says that signature validation MUST fail if CMSAlgorithmProtection doesn't match the SignerInfo
     */
    public function testCMSAlgorithmProtection(): void
    {
        [$private, $x509] = self::createSigningKey();
        $sign = static function (array $protection) use ($private, $x509): string {
            $cms = new SignedData('signed document');
            $signer = $cms->addSigner($x509);
            $signer->setSignedAttr('id-aa-CMSAlgorithmProtection', $protection);
            $private->sign($signer);
            return "$cms";
        };

        $cms = $sign(['digestAlgorithm' => ['algorithm' => 'id-sha256'], 'signatureAlgorithm' => ['algorithm' => 'ecdsa-with-SHA256']]);
        $this->assertTrue(CMS::load($cms)->validateSignature(false));

        $cms = $sign(['digestAlgorithm' => ['algorithm' => 'id-sha512'], 'signatureAlgorithm' => ['algorithm' => 'ecdsa-with-SHA256']]);
        $this->assertFalse(CMS::load($cms)->validateSignature(false));

        $cms = $sign(['digestAlgorithm' => ['algorithm' => 'id-sha256'], 'signatureAlgorithm' => ['algorithm' => 'ecdsa-with-SHA512']]);
        $this->assertFalse(CMS::load($cms)->validateSignature(false));

        // RFC 4055 says that absent parameters and NULL parameters are equivalent
        $private = RSA::createKey(1024)->withPadding(RSA::SIGNATURE_PKCS1);
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib');
        $x509->makeCA();
        $private->sign($x509);
        $sign = static function (array $protection) use ($private, $x509): string {
            $cms = new SignedData('signed document');
            $signer = $cms->addSigner($x509);
            $signer->setSignedAttr('id-aa-CMSAlgorithmProtection', $protection);
            $private->sign($signer);
            return "$cms";
        };
        $cms = $sign(['digestAlgorithm' => ['algorithm' => 'id-sha256'], 'signatureAlgorithm' => ['algorithm' => 'sha256WithRSAEncryption']]);
        $this->assertTrue(CMS::load($cms)->validateSignature(false));
        $cms = $sign(['digestAlgorithm' => ['algorithm' => 'id-sha256', 'parameters' => null], 'signatureAlgorithm' => ['algorithm' => 'sha256WithRSAEncryption', 'parameters' => null]]);
        $this->assertTrue(CMS::load($cms)->validateSignature(false));
    }

    public function testNestedTimestampTokens(): void
    {
        // a timestamp token is a SignedData of its own, whose signer can have a timestamp token too
        $cms = null;
        for ($i = 0; $i < 30; $i++) {
            $cms = self::signedDataWithTimestampToken($cms);
        }
        $cms = CMS::load($cms);

        // the tokens are decoded as they're accessed, each one deeper than the one before it
        $this->expectException(ExcessivelyDeepDataException::class);
        for ($i = 1; $i < 30; $i++) {
            $cms = $cms['content']['signerInfos'][0]['unsignedAttrs'][0]['value'][0];
        }
    }

    /**
     * A SignedData with one signer whose only unsigned attribute is $token, as an id-aa-timeStampToken
     */
    private static function signedDataWithTimestampToken(?string $token): string
    {
        $signer = [
            'version' => 'v1',
            'sid' => ['issuerAndSerialNumber' => ['issuer' => ['rdnSequence' => []], 'serialNumber' => new BigInteger(1)]],
            'digestAlgorithm' => ['algorithm' => 'id-sha256'],
            'signatureAlgorithm' => ['algorithm' => 'rsaEncryption'],
            'signature' => '',
        ];
        if (isset($token)) {
            $signer['unsignedAttrs'] = [['type' => 'id-aa-timeStampToken', 'value' => [new Element($token)]]];
        }
        $signedData = ASN1::encodeDER([
            'version' => 'v1',
            'digestAlgorithms' => [['algorithm' => 'id-sha256']],
            'encapContentInfo' => ['eContentType' => 'id-data'],
            'signerInfos' => [$signer],
        ], Maps\SignedData::MAP);
        return ASN1::encodeDER(['contentType' => 'id-signedData', 'content' => new Element($signedData)], Maps\ContentInfo::MAP);
    }

    public function testModifiedCertificateIsEncoded(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/cms.pem'));
        $cms['content']['certificates'][0]['certificate']['tbsCertificate']['serialNumber'] = new BigInteger(12345);

        $cms = CMS::load($cms->getEncoded());
        $this->assertSame('12345', (string) $cms['content']['certificates'][0]['certificate']['tbsCertificate']['serialNumber']);
    }

    public function testModifiedCRLIsEncoded(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/cms.pem'));
        $cms['content']['crls'] = [['crl' => CRL::load(file_get_contents(__DIR__ . '/../X509/crl.bin'))]];
        $cms = CMS::load($cms->getEncoded());
        $this->assertInstanceOf(CRL::class, $cms['content']['crls'][0]['crl']);
        $cms['content']['crls'][0]['crl']['tbsCertList']['revokedCertificates'] = [];

        $cms = CMS::load($cms->getEncoded());
        $this->assertCount(0, $cms['content']['crls'][0]['crl']['tbsCertList']['revokedCertificates'] ?? []);
    }

    public function testModifiedCMSIsOnlyEncodedOnce(): void
    {
        $cms = CMS::load(file_get_contents(__DIR__ . '/cms.pem'));
        $cms['content']['encapContentInfo']['eContent'] = 'hello';
        $this->assertFalse($cms->hasEncoded());

        // reading any part of the CMS encodes the changes. that encoding is what later reads and getEncoded() should use
        $this->assertSame('v1', (string) $cms['content']['version']);
        $this->assertTrue($cms->hasEncoded());
        $this->assertSame('hello', (string) CMS::load($cms->getEncoded())['content']['encapContentInfo']['eContent']);
    }
}
