<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2015-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\File\X509;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\Crypt\RSA;
use phpseclib4\Crypt\DSA;
use phpseclib4\Crypt\EC;
use phpseclib4\Exception\BadMethodCallException;
use phpseclib4\File\ASN1\ExcessivelyDeepData;
use phpseclib4\Exception\ResourceLimitException;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Constructed;
use phpseclib4\File\ASN1\Element;
use phpseclib4\File\ASN1\MalformedData;
use phpseclib4\File\ASN1\Types\Boolean;
use phpseclib4\File\ASN1\Types\OctetString;
use phpseclib4\File\ASN1\Types\PrintableString;
use phpseclib4\File\ASN1\Types\UTF8String;
use phpseclib4\File\CMS;
use phpseclib4\File\Common\ValidationErrorReason;
use phpseclib4\File\CRL;
use phpseclib4\File\X509;
use phpseclib4\Math\BigInteger;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_keys;
use function array_map;
use function base64_decode;
use function base64_encode;
use function bin2hex;
use function boolval;
use function chr;
use function fclose;
use function fgets;
use function file_get_contents;
use function function_exists;
use function getrusage;
use function hrtime;
use function is_resource;
use function microtime;
use function pack;
use function parse_url;
use function proc_close;
use function proc_open;
use function proc_terminate;
use function str_repeat;
use function str_replace;
use function strlen;
use function strval;
use function trim;
use function usleep;

final class X509Test extends PhpseclibTestCase
{
    /**
     * @var resource|false|null
     */
    private $server;

    /**
     * @var array<int, resource>
     */
    private array $serverPipes = [];

    /**
     * @var list<string>
     */
    private array $urlFetches = [];

    public function tearDown(): void
    {
        $this->stopURLFetchServer();
        self::setVar(new X509(), 'urlFetchCallback', null);
        X509::setURLFetchConnectTimeout(5);
        X509::setURLFetchTimeout(10);
        X509::setURLFetchMaxSize(65536);
        self::setVar(new X509(), 'urlFetchDeadline', null);
        X509::strictDNComparison();
        X509::checkNameConstraints();
        X509::removeHandledCriticalExtension('1.3.6.1.4.1.99999.1');
        X509::clearCAStore();
        X509::setTargetValidationDate('now');
        parent::tearDown();
    }

    public function testExtensionMapping(): void
    {
        $test = '-----BEGIN CERTIFICATE-----
MIIG1jCCBL6gAwIBAgITUAAAAA0qg8bE6DhrLAAAAAAADTANBgkqhkiG9w0BAQsF
ADAiMSAwHgYDVQQDExcuU2VjdXJlIEVudGVycHJpc2UgQ0EgMTAeFw0xNTAyMjMx
NTE1MDdaFw0xNjAyMjMxNTE1MDdaMD8xFjAUBgoJkiaJk/IsZAEZFgZzZWN1cmUx
DjAMBgNVBAMTBVVzZXJzMRUwEwYDVQQDEwxtZXRhY2xhc3NpbmcwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDMdG1CzR/gTalbLN9J+2cvMGeD7wsR7S78
HU5hdwE+kECROjRAcjFBOR57ezSDrkmhkTzo28tj0oAHjOh8N9vuXtASfZSCXugx
H+ImJ+E7PA4aXBp+0H2hohW9sXNNCFiVNmJLX66O4bxIeKtVRq/+eSNijV4OOEkC
zMyTHAUbOFP0t6KoJtM1syNoQ1+fKdfcjz5XtiEzSVcp2zf0MwNFSeZSgGQ0jh8A
Kd6YVKA8ZnrqOWZxKETT+bBNTjIT0ggjQfzcE4zW2RzrN7zWabUowoU92+DAp4s3
sAEywX9ISSge62DEzTnZZSf9bpoScAfT8raRFA3BkoJ/s4c4CgfPAgMBAAGjggLm
MIIC4jAdBgNVHQ4EFgQULlIyJL9+ZwAI/SkVdsJMxFOVp+EwHwYDVR0jBBgwFoAU
5nEIMEUT5mMd1WepmviwgK7dIzwwggEKBgNVHR8EggEBMIH+MIH7oIH4oIH1hoG5
bGRhcDovLy9DTj0uU2VjdXJlJTIwRW50ZXJwcmlzZSUyMENBJTIwMSxDTj1hdXRo
LENOPUNEUCxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1TZXJ2aWNlcyxD
Tj1Db25maWd1cmF0aW9uLERDPXNlY3VyZT9jZXJ0aWZpY2F0ZVJldm9jYXRpb25M
aXN0P2Jhc2U/b2JqZWN0Q2xhc3M9Y1JMRGlzdHJpYnV0aW9uUG9pbnSGN2h0dHA6
Ly9jcmwuc2VjdXJlb2JzY3VyZS5jb20vP2FjdGlvbj1jcmwmY2E9ZW50ZXJwcmlz
ZTEwgccGCCsGAQUFBwEBBIG6MIG3MIG0BggrBgEFBQcwAoaBp2xkYXA6Ly8vQ049
LlNlY3VyZSUyMEVudGVycHJpc2UlMjBDQSUyMDEsQ049QUlBLENOPVB1YmxpYyUy
MEtleSUyMFNlcnZpY2VzLENOPVNlcnZpY2VzLENOPUNvbmZpZ3VyYXRpb24sREM9
c2VjdXJlP2NBQ2VydGlmaWNhdGU/YmFzZT9vYmplY3RDbGFzcz1jZXJ0aWZpY2F0
aW9uQXV0aG9yaXR5MBcGCSsGAQQBgjcUAgQKHggAVQBzAGUAcjAOBgNVHQ8BAf8E
BAMCBaAwKQYDVR0lBCIwIAYKKwYBBAGCNwoDBAYIKwYBBQUHAwQGCCsGAQUFBwMC
MC4GA1UdEQQnMCWgIwYKKwYBBAGCNxQCA6AVDBNtZXRhY2xhc3NpbmdAc2VjdXJl
MEQGCSqGSIb3DQEJDwQ3MDUwDgYIKoZIhvcNAwICAgCAMA4GCCqGSIb3DQMEAgIA
gDAHBgUrDgMCBzAKBggqhkiG9w0DBzANBgkqhkiG9w0BAQsFAAOCAgEAKNmjYh+h
cObJEM0CWgz50jOYKZ4M5iIxoAWgrYY9Pv+0O9aPjvPLzjd5bY322L8lxh5wy5my
DKmip+irzjdVdxzQfoyy+ceODmCbX9L6MfEDn0RBzdwjLe1/eOxE1na0sZztrVCc
yt5nI91NNGZJUcVqVQsIA/25FWlkvo/FTfuqTuXdQiEVM5MCKJI915anmTdugy+G
0CmBJALIxtyz5P7sZhaHZFNdpKnx82QsauErqjP9H0RXc6VXX5qt+tEDvYfSlFcc
0lv3aQnV/eIdfm7APJkQ3lmNWWQwdkVf7adXJ7KAAPHSt1yvSbVxThJR/jmIkyeQ
XW/TOP5m7JI/GrmvdlzI1AgwJ+zO8fOmCDuif99pDb1CvkzQ65RZ8p5J1ZV6hzlb
VvOhn4LDnT1jnTcEqigmx1gxM/5ifvMorXn/ItMjKPlb72vHpeF7OeKE8GHsvZAm
osHcKyJXbTIcXchmpZX1efbmCMJBqHgJ/qBTBMl9BX0+YqbTZyabRJSs9ezbTRn0
oRYl21Q8EnvS71CemxEUkSsKJmfJKkQNCsOjc8AbX/V/X9R7LJkH3UEx6K2zQQKK
k6m17mi63YW/+iPCGOWZ2qXmY5HPEyyF2L4L4IDryFJ+8xLyw3pH9/yp5aHZDtp6
833K6qyjgHJT+fUzSEYpiwF5rSBJIGClOCY=
-----END CERTIFICATE-----';

        $cert = X509::load($test);

        $this->assertIsArray($cert->toArray()['tbsCertificate']['extensions'][3]['extnValue']);
        $this->assertInstanceOf(Constructed::class, $cert->getExtension('id-pe-authorityInfoAccess')['extnValue']);
        $this->assertFalse($cert->getExtension('id-pe-authorityInfoAccess')['critical']);
        $this->assertInstanceOf(Boolean::class, $cert['tbsCertificate']['extensions'][3]['critical']);

        $this->assertEquals(1, $cert['tbsCertificate']->depth);
        $this->assertEquals(2, $cert['tbsCertificate']['extensions']->depth);
        $this->assertEquals(3, $cert['tbsCertificate']['extensions'][3]->depth);
        $this->assertEquals(4, $cert['tbsCertificate']['extensions'][3]['extnValue']->depth);

        $this->assertEquals(
            $cert->getEncoded(),
            $cert['tbsCertificate']->parent->getEncoded()
        );
        $this->assertEquals(
            $cert['tbsCertificate']->getEncoded(),
            $cert['tbsCertificate']['extensions']->parent->getEncoded()
        );
        $this->assertEquals(
            $cert['tbsCertificate']['extensions']->getEncoded(),
            $cert['tbsCertificate']['extensions'][3]->parent->getEncoded()
        );
        $this->assertEquals(
            $cert['tbsCertificate']['extensions'][3]->getEncoded(),
            $cert['tbsCertificate']['extensions'][3]['extnValue']->parent->getEncoded()
        );

        $this->assertEquals('tbsCertificate', $cert['tbsCertificate']->key);
        $this->assertEquals('extensions', $cert['tbsCertificate']['extensions']->key);
        $this->assertEquals(3, $cert['tbsCertificate']['extensions'][3]->key);
        $this->assertEquals('extnValue', $cert['tbsCertificate']['extensions'][3]['extnValue']->key);
    }

    public function testLoadUnsupportedExtension(): void
    {
        $test = '-----BEGIN CERTIFICATE-----
MIIG1jCCBL6gAwIBAgITUAAAAA0qg8bE6DhrLAAAAAAADTANBgkqhkiG9w0BAQsF
ADAiMSAwHgYDVQQDExcuU2VjdXJlIEVudGVycHJpc2UgQ0EgMTAeFw0xNTAyMjMx
NTE1MDdaFw0xNjAyMjMxNTE1MDdaMD8xFjAUBgoJkiaJk/IsZAEZFgZzZWN1cmUx
DjAMBgNVBAMTBVVzZXJzMRUwEwYDVQQDEwxtZXRhY2xhc3NpbmcwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDMdG1CzR/gTalbLN9J+2cvMGeD7wsR7S78
HU5hdwE+kECROjRAcjFBOR57ezSDrkmhkTzo28tj0oAHjOh8N9vuXtASfZSCXugx
H+ImJ+E7PA4aXBp+0H2hohW9sXNNCFiVNmJLX66O4bxIeKtVRq/+eSNijV4OOEkC
zMyTHAUbOFP0t6KoJtM1syNoQ1+fKdfcjz5XtiEzSVcp2zf0MwNFSeZSgGQ0jh8A
Kd6YVKA8ZnrqOWZxKETT+bBNTjIT0ggjQfzcE4zW2RzrN7zWabUowoU92+DAp4s3
sAEywX9ISSge62DEzTnZZSf9bpoScAfT8raRFA3BkoJ/s4c4CgfPAgMBAAGjggLm
MIIC4jAdBgNVHQ4EFgQULlIyJL9+ZwAI/SkVdsJMxFOVp+EwHwYDVR0jBBgwFoAU
5nEIMEUT5mMd1WepmviwgK7dIzwwggEKBgNVHR8EggEBMIH+MIH7oIH4oIH1hoG5
bGRhcDovLy9DTj0uU2VjdXJlJTIwRW50ZXJwcmlzZSUyMENBJTIwMSxDTj1hdXRo
LENOPUNEUCxDTj1QdWJsaWMlMjBLZXklMjBTZXJ2aWNlcyxDTj1TZXJ2aWNlcyxD
Tj1Db25maWd1cmF0aW9uLERDPXNlY3VyZT9jZXJ0aWZpY2F0ZVJldm9jYXRpb25M
aXN0P2Jhc2U/b2JqZWN0Q2xhc3M9Y1JMRGlzdHJpYnV0aW9uUG9pbnSGN2h0dHA6
Ly9jcmwuc2VjdXJlb2JzY3VyZS5jb20vP2FjdGlvbj1jcmwmY2E9ZW50ZXJwcmlz
ZTEwgccGCCsGAQUFBwEBBIG6MIG3MIG0BggrBgEFBQcwAoaBp2xkYXA6Ly8vQ049
LlNlY3VyZSUyMEVudGVycHJpc2UlMjBDQSUyMDEsQ049QUlBLENOPVB1YmxpYyUy
MEtleSUyMFNlcnZpY2VzLENOPVNlcnZpY2VzLENOPUNvbmZpZ3VyYXRpb24sREM9
c2VjdXJlP2NBQ2VydGlmaWNhdGU/YmFzZT9vYmplY3RDbGFzcz1jZXJ0aWZpY2F0
aW9uQXV0aG9yaXR5MBcGCSsGAQQBgjcUAgQKHggAVQBzAGUAcjAOBgNVHQ8BAf8E
BAMCBaAwKQYDVR0lBCIwIAYKKwYBBAGCNwoDBAYIKwYBBQUHAwQGCCsGAQUFBwMC
MC4GA1UdEQQnMCWgIwYKKwYBBAGCNxQCA6AVDBNtZXRhY2xhc3NpbmdAc2VjdXJl
MEQGCSqGSIb3DQEJDwQ3MDUwDgYIKoZIhvcNAwICAgCAMA4GCCqGSIb3DQMEAgIA
gDAHBgUrDgMCBzAKBggqhkiG9w0DBzANBgkqhkiG9w0BAQsFAAOCAgEAKNmjYh+h
cObJEM0CWgz50jOYKZ4M5iIxoAWgrYY9Pv+0O9aPjvPLzjd5bY322L8lxh5wy5my
DKmip+irzjdVdxzQfoyy+ceODmCbX9L6MfEDn0RBzdwjLe1/eOxE1na0sZztrVCc
yt5nI91NNGZJUcVqVQsIA/25FWlkvo/FTfuqTuXdQiEVM5MCKJI915anmTdugy+G
0CmBJALIxtyz5P7sZhaHZFNdpKnx82QsauErqjP9H0RXc6VXX5qt+tEDvYfSlFcc
0lv3aQnV/eIdfm7APJkQ3lmNWWQwdkVf7adXJ7KAAPHSt1yvSbVxThJR/jmIkyeQ
XW/TOP5m7JI/GrmvdlzI1AgwJ+zO8fOmCDuif99pDb1CvkzQ65RZ8p5J1ZV6hzlb
VvOhn4LDnT1jnTcEqigmx1gxM/5ifvMorXn/ItMjKPlb72vHpeF7OeKE8GHsvZAm
osHcKyJXbTIcXchmpZX1efbmCMJBqHgJ/qBTBMl9BX0+YqbTZyabRJSs9ezbTRn0
oRYl21Q8EnvS71CemxEUkSsKJmfJKkQNCsOjc8AbX/V/X9R7LJkH3UEx6K2zQQKK
k6m17mi63YW/+iPCGOWZ2qXmY5HPEyyF2L4L4IDryFJ+8xLyw3pH9/yp5aHZDtp6
833K6qyjgHJT+fUzSEYpiwF5rSBJIGClOCY=
-----END CERTIFICATE-----';

        $cert = X509::load($test);

        $expected = base64_decode('MDUwDgYIKoZIhvcNAwICAgCAMA4GCCqGSIb3DQMEAgIAgDAHBgUrDgMCBzAKBggqhkiG9w0DBw==');
        $this->assertEquals($expected, $cert->toArray()['tbsCertificate']['extensions'][8]['extnValue']->value);
        $this->assertEquals($expected, $cert['tbsCertificate']['extensions'][8]['extnValue']->value);
        $this->assertEquals($expected, $cert->getExtension('pkcs-9-at-smimeCapabilities')['extnValue']->value);
    }

    public function testSaveUnsupportedExtension(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIDITCCAoqgAwIBAgIQT52W2WawmStUwpV8tBV9TTANBgkqhkiG9w0BAQUFADBM
MQswCQYDVQQGEwJaQTElMCMGA1UEChMcVGhhd3RlIENvbnN1bHRpbmcgKFB0eSkg
THRkLjEWMBQGA1UEAxMNVGhhd3RlIFNHQyBDQTAeFw0xMTEwMjYwMDAwMDBaFw0x
MzA5MzAyMzU5NTlaMGgxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlh
MRYwFAYDVQQHFA1Nb3VudGFpbiBWaWV3MRMwEQYDVQQKFApHb29nbGUgSW5jMRcw
FQYDVQQDFA53d3cuZ29vZ2xlLmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkC
gYEA3rcmQ6aZhc04pxUJuc8PycNVjIjujI0oJyRLKl6g2Bb6YRhLz21ggNM1QDJy
wI8S2OVOj7my9tkVXlqGMaO6hqpryNlxjMzNJxMenUJdOPanrO/6YvMYgdQkRn8B
d3zGKokUmbuYOR2oGfs5AER9G5RqeC1prcB6LPrQ2iASmNMCAwEAAaOB5zCB5DAM
BgNVHRMBAf8EAjAAMDYGA1UdHwQvMC0wK6ApoCeGJWh0dHA6Ly9jcmwudGhhd3Rl
LmNvbS9UaGF3dGVTR0NDQS5jcmwwKAYDVR0lBCEwHwYIKwYBBQUHAwEGCCsGAQUF
BwMCBglghkgBhvhCBAEwcgYIKwYBBQUHAQEEZjBkMCIGCCsGAQUFBzABhhZodHRw
Oi8vb2NzcC50aGF3dGUuY29tMD4GCCsGAQUFBzAChjJodHRwOi8vd3d3LnRoYXd0
ZS5jb20vcmVwb3NpdG9yeS9UaGF3dGVfU0dDX0NBLmNydDANBgkqhkiG9w0BAQUF
AAOBgQAhrNWuyjSJWsKrUtKyNGadeqvu5nzVfsJcKLt0AMkQH0IT/GmKHiSgAgDp
ulvKGQSy068Bsn5fFNum21K5mvMSf3yinDtvmX3qUA12IxL/92ZzKbeVCq3Yi7Le
IOkKcGQRCMha8X2e7GmlpdWC1ycenlbN0nbVeSv3JUMcafC4+Q==
-----END CERTIFICATE-----');

        $oid = '1.2.3.4';
        $value = ASN1::encodeOID($oid);
        $ext = chr(ASN1::TYPE_OBJECT_IDENTIFIER) . ASN1::encodeLength(strlen($value)) . $value;
        $value = 'zzzzzzzzz';
        $ext .= chr(ASN1::TYPE_OCTET_STRING) . ASN1::encodeLength(strlen($value)) . $value;
        $ext = chr(ASN1::TYPE_SEQUENCE | 0x20) . ASN1::encodeLength(strlen($ext)) . $ext;

        $this->assertCount(4, $x509['tbsCertificate']['extensions']);

        $x509['tbsCertificate']['extensions'][4] = new Element($ext);

        $this->assertCount(5, $x509['tbsCertificate']['extensions']);
        $x509 = X509::load("$x509");
        $this->assertCount(5, $x509['tbsCertificate']['extensions']);

        // the order for this matters. if you do unset($x509['tbsCertificate']['extensions'][0]) first
        // then what had been $x509['tbsCertificate']['extensions'][4] will all of a sudden be
        // $x509['tbsCertificate']['extensions'][3]
        unset($x509['tbsCertificate']['extensions'][4]);
        unset($x509['tbsCertificate']['extensions'][0]);

        $this->assertCount(3, $x509['tbsCertificate']['extensions']);
        $x509 = X509::load("$x509");
        $this->assertCount(3, $x509['tbsCertificate']['extensions']);

        // the following won't work because phpseclib doesn't save unknown / unsupported extensions
        // the chief reason for this is that it doesn't know how to encode extensions it doesn't know
        // about. like if you pass a string is that supposed to be a UTF8String or an OctetString?
        // phpseclib don't know! i suppose an exception could be made if $value is an ASN1\Element
        // but no such exception currently exists
        //$x509->setExtension($oid, $value, true);
        //$this->assertCount(4, $x509['tbsCertificate']['extensions']);
        //$x509 = X509::load("$x509");
        //$this->assertCount(4, $x509['tbsCertificate']['extensions']);
    }

    #[Group('github705')]
    public function testSaveNullRSAParam(): void
    {
        $privKey = PublicKeyLoader::load('-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQDMswfEpAgnUDWA74zZw5XcPsWh1ly1Vk99tsqwoFDkLF7jvXy1
dDLHYfuquvfxCgcp8k/4fQhx4ubR8bbGgEq9B05YRnViK0R0iBB5Ui4IaxWYYhKE
8xqAEH2fL+/7nsqqNFKkEN9KeFwc7WbMY49U2adlMrpBdRjk1DqIEW3QTwIDAQAB
AoGBAJ+83cT/1DUJjJcPWLTeweVbPtJp+3Ku5d1OdaGbmURVs764scbP5Ihe2AuF
V9LLZoe/RdS9jYeB72nJ3D3PA4JVYYgqMOnJ8nlUMNQ+p0yGl5TqQk6EKLI8MbX5
kQEazNqFXsiWVQXubAd5wjtb6g0n0KD3zoT/pWLES7dtUFexAkEA89h5+vbIIl2P
H/NnkPie2NWYDZ1YiMGHFYxPDwsd9KCZMSbrLwAhPg9bPgqIeVNfpwxrzeksS6D9
P98tJt335QJBANbnCe+LhDSrkpHMy9aOG2IdbLGG63MSRUCPz8v2gKPq3kYXDxq6
Y1iqF8N5g0k5iirHD2qlWV5Q+nuGvFTafCMCQQC1wQiC0IkyXEw/Q31RqI82Dlcs
5rhEDwQyQof3LZEhcsdcxKaOPOmKSYX4A3/f9w4YBIEiVQfoQ1Ig1qfgDZklAkAT
TQDJcOBY0qgBTEFqbazr7PScJR/0X8m0eLYS/XqkPi3kYaHLpr3RcsVbmwg9hVtx
aBtsWpliLSex/HHhtRW9AkBGcq67zKmEpJ9kXcYLEjJii3flFS+Ct/rNm+Hhm1l7
4vca9v/F2hGVJuHIMJ8mguwYlNYzh2NqoIDJTtgOkBmt
-----END RSA PRIVATE KEY-----');
        $this->assertInstanceOf(RSA\PrivateKey::class, $privKey);
        $privKey = $privKey
            ->withPadding(RSA::SIGNATURE_PKCS1)
            ->withHash('sha1');

        $pubKey = $privKey->getPublicKey();

        $cert = new X509();
        $cert->addDNProp('id-at-organizationName', 'phpseclib demo cert');
        $cert->setPublicKey($pubKey);
        $cert->setEndDate('lifetime');
        $privKey->sign($cert);

        $this->assertArrayHasKey('parameters', $cert['signatureAlgorithm']->toArray());
        $this->assertArrayHasKey('parameters', $cert['tbsCertificate']['signature']->toArray());
    }

    public function testValidityDatesFrom2050UseGeneralizedTime(): void
    {
        $key = RSA::createKey(1024);

        $dates = [
            '2049-12-31 23:59:59' => 'utcTime',
            '2050-01-01 00:00:00' => 'generalTime',
            '2066-06-01 00:00:00' => 'generalTime',
        ];
        foreach ($dates as $date => $expected) {
            $cert = new X509($key->getPublicKey());
            $cert->addDNProp('id-at-commonName', 'date.example.com');
            $cert->setStartDate('2025-01-01 00:00:00');
            $cert->setEndDate($date);
            $key->sign($cert);

            $validity = X509::load("$cert")->toArray()['tbsCertificate']['validity'];
            $notAfter = (array) $validity['notAfter'];

            $this->assertSame([$expected], array_keys($notAfter), "notAfter for $date should be encoded as $expected");
            $this->assertSame($date, $notAfter[$expected]->format('Y-m-d H:i:s'));
        }
    }

    public function testSetMGFHash(): void
    {
        $publicKey = RSA::createKey(512)->getPublicKey();
        $x509 = new X509($publicKey);

        $x509->setMGFHash('sha1');

        $updatedPublicKey = $x509->getPublicKey();
        $this->assertInstanceOf(RSA::class, $updatedPublicKey);
        $this->assertSame('sha1', $updatedPublicKey->getMGFHash()->getHash());
        $this->assertSame('sha256', $publicKey->getMGFHash()->getHash());

        $ec = new X509(EC::createKey('ed25519')->getPublicKey());
        $this->expectException(BadMethodCallException::class);
        $ec->setMGFHash('sha1');
    }

    public function testGetOID(): void
    {
        $this->assertSame('1.2.840.113549.1.1.5', ASN1::getOIDFromName('1.2.840.113549.1.1.5'));
        $this->assertSame('1.2.840.113549.1.1.5', ASN1::getOIDFromName('sha1WithRSAEncryption'));
        $this->assertSame('zzz', ASN1::getOIDFromName('zzz'));
    }

    public function testIPAddressSubjectAltNamesDecoding(): void
    {
        $test = '-----BEGIN CERTIFICATE-----
MIIEcTCCAlmgAwIBAgIBDjANBgkqhkiG9w0BAQsFADAfMR0wGwYDVQQDDBQuU2Vj
dXJlIElzc3VpbmcgQ0EgMTAeFw0xNjAxMjUyMzIwMjZaFw0yMTAxMjYyMzIwMjZa
MBoxGDAWBgNVBAMMDzIwNC4xNTIuMjAwLjI1MDCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBAM9lMPiYQ26L5qXR1rlUXM0Z3DeRhDsJ/9NadLFJnvxKCV5L
M9rlrThpK6V5VbgPgEwKVLXGtJoGSEUkLd4roJ25ZTH08GcYszWyp8nLPQRovYnN
+aeE1aefnHcpt524f0Es9NFXh0uwRWV3ZCWSwN+mo9Qo6507KZq+q34if7/q9+De
O5RJumVQWc9OCjCt6pQBnBua9oCAca+SIHftOdgWXqVw+Xvl6/dLeF70jJD43P00
+bdAnGDgBdgO+p+K+XrOCaCWMcCsRX5xiK4hUG54UM5ayBST+McyfjsKxpO2djPg
FlSL0RLg+Nj8WehANUUuaNU874Pp3FV5GTI0ZbUCAwEAAaOBvDCBuTAMBgNVHRMB
Af8EAjAAMAsGA1UdDwQEAwIF4DATBgNVHSUEDDAKBggrBgEFBQcDATAhBgNVHREE
GjAYhwTMmMj6hxAgAQRw8wkACQAAAAAAAAADMEMGA1UdHwQ8MDowOKA2oDSGMmh0
dHA6Ly9jcmwuc2VjdXJlb2JzY3VyZS5jb20vP2FjdGlvbj1jcmwmY2E9aXNzdWUx
MB8GA1UdIwQYMBaAFOJWVCX4poZSBzemgihf9dAhFNHJMA0GCSqGSIb3DQEBCwUA
A4ICAQAce9whx4InRtzk1to6oeRxTCbeNDjNFuTkotphSws4hDoaz3nyFLSYyMT4
aKFnNP9AmMS5nEXphtP4HP9wAluTcAFMuip0rDJjiRA/khIE27KurO6cg1faFWHl
6lh6xnEf9UFZZzTLsXt2miBiMb8olgPrBuVFWjPZ/ConesJRZRFqMd5mfntXC+2V
zRcXdtwp9h/Am/WuvjsG/gBAPdeRNKffCokIcgfvffd2oklSDD0T9baG2MTgaxnX
oG6e5saWjoN8bLWuCJpvjA7aErXQwXUyXx1nrTWQ1TCR2N+M62X7e07jZLKSAECP
v6SqZ9/LDmCacVQbfg4wDC/gbpjDSKaD5fkusH6leXleWQ7X8Z03LsKvVq43a71z
jO61kkiFAh3CegWsY+TSYjZxDq58xGMiE7y/fK+SHQXDLyY7HU4eky2l3DSy8bXQ
p64vTJ/OmAcXVNUASfBCNw0kpxuFjlxers/+6zheowB1RIKo0xvSRC4cEDRl/jFA
b7WUT/MIe6B1r0v1gxHnFG2bFI/MhTT9V+tICOLo7+69z4jf/OFkzjYvqq2QWPgc
sE3f2TNnmKFRJx67bEMoaaWLIR94Yuq/TWB6dTiWwk9meZkGG3OjQg/YbO6vl/Am
NDEuGt30Vl2de7G1glnhaceB6Q9KfH7p2gAwNP9JMTtx3PtEcA==
-----END CERTIFICATE-----';

        $cert = X509::load($test);
        $this->assertEquals('204.152.200.250', $cert['tbsCertificate']['extensions'][3]['extnValue'][0]['iPAddress']);
        $this->assertEquals('2001:470:f309:9::3', $cert['tbsCertificate']['extensions'][3]['extnValue'][1]['iPAddress']);

        $this->assertSame('204.152.200.250', (string) $cert->getExtension('id-ce-subjectAltName')['extnValue'][0]);
        $this->assertSame('2001:470:f309:9::3', (string) $cert->getExtension('id-ce-subjectAltName')['extnValue'][1]);
    }

    public function testPostalAddress(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIFzzCCBLegAwIBAgIDAfdlMA0GCSqGSIb3DQEBBQUAMHMxCzAJBgNVBAYTAlBM
MSgwJgYDVQQKDB9LcmFqb3dhIEl6YmEgUm96bGljemVuaW93YSBTLkEuMSQwIgYD
VQQDDBtDT1BFIFNaQUZJUiAtIEt3YWxpZmlrb3dhbnkxFDASBgNVBAUTC05yIHdw
aXN1OiA2MB4XDTExMTEwOTA2MDAwMFoXDTEzMTEwOTA2MDAwMFowgdkxCzAJBgNV
BAYTAlBMMRwwGgYDVQQKDBNVcnrEhWQgTWlhc3RhIEdkeW5pMRswGQYDVQQFExJQ
RVNFTDogNjEwNjA2MDMxMTgxGTAXBgNVBAMMEEplcnp5IFByemV3b3Jza2kxTzBN
BgNVBBAwRgwiQWwuIE1hcnN6YcWCa2EgUGnFgnN1ZHNraWVnbyA1Mi81NAwNODEt
MzgyIEdkeW5pYQwGUG9sc2thDAlwb21vcnNraWUxDjAMBgNVBCoMBUplcnp5MRMw
EQYDVQQEDApQcnpld29yc2tpMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCM
m5vjGqHPthJCMqKpqssSISRos0PYDTcEQzyyurfX67EJWKtZj6HNwuDMEGJ02iBN
ZfjUl7r8dIi28bSKhNlsfycXZKYRcIjp0+r5RqtR2auo9GQ6veKb61DEAGIqaR+u
LLcJVTHCu0w9oXLGbRlGth5eNoj03CxXVAH2IfhbNwIDAQABo4IChzCCAoMwDAYD
VR0TAQH/BAIwADCCAUgGA1UdIAEB/wSCATwwggE4MIIBNAYJKoRoAYb3IwEBMIIB
JTCB3QYIKwYBBQUHAgIwgdAMgc1EZWtsYXJhY2phIHRhIGplc3Qgb8Wbd2lhZGN6
ZW5pZW0gd3lkYXdjeSwgxbxlIHRlbiBjZXJ0eWZpa2F0IHpvc3RhxYIgd3lkYW55
IGpha28gY2VydHlmaWthdCBrd2FsaWZpa293YW55IHpnb2RuaWUgeiB3eW1hZ2Fu
aWFtaSB1c3Rhd3kgbyBwb2RwaXNpZSBlbGVrdHJvbmljem55bSBvcmF6IHRvd2Fy
enlzesSFY3ltaSBqZWogcm96cG9yesSFZHplbmlhbWkuMEMGCCsGAQUFBwIBFjdo
dHRwOi8vd3d3Lmtpci5jb20ucGwvY2VydHlmaWthY2phX2tsdWN6eS9wb2xpdHlr
YS5odG1sMAkGA1UdCQQCMAAwIQYDVR0RBBowGIEWai5wcnpld29yc2tpQGdkeW5p
YS5wbDAOBgNVHQ8BAf8EBAMCBkAwgZ4GA1UdIwSBljCBk4AU3TGldJXipN4oGS3Z
YmnBDMFs8gKhd6R1MHMxCzAJBgNVBAYTAlBMMSgwJgYDVQQKDB9LcmFqb3dhIEl6
YmEgUm96bGljemVuaW93YSBTLkEuMSQwIgYDVQQDDBtDT1BFIFNaQUZJUiAtIEt3
YWxpZmlrb3dhbnkxFDASBgNVBAUTC05yIHdwaXN1OiA2ggJb9jBIBgNVHR8EQTA/
MD2gO6A5hjdodHRwOi8vd3d3Lmtpci5jb20ucGwvY2VydHlmaWthY2phX2tsdWN6
eS9DUkxfT1pLMzIuY3JsMA0GCSqGSIb3DQEBBQUAA4IBAQBYPIqnAreyeql7/opJ
jcar/qWZy9ruhB2q0lZFsJOhwgMnbQXzp/4vv93YJqcHGAXdHP6EO8FQX47mjo2Z
KQmi+cIHJHLONdX/3Im+M17V0iNAh7Z1lOSfTRT+iiwe/F8phcEaD5q2RmvYusR7
zXZq/cLL0If0hXoPZ/EHQxjN8pxzxiUx6bJAgturnIMEfRNesxwghdr1dkUjOhGL
f3kHVzgM6j3VAM7oFmMUb5y5s96Bzl10DodWitjOEH0vvnIcsppSxH1C1dCAi0o9
f/1y2XuLNhBNHMAyTqpYPX8Yvav1c+Z50OMaSXHAnTa20zv8UtiHbaAhwlifCelU
Mj93
-----END CERTIFICATE-----');
        $expected = [
            "Al. Marsza\xC5\x82ka Pi\xC5\x82sudskiego 52/54",
            '81-382 Gdynia',
            'Polska',
            'pomorskie',
        ];
        $actual = $x509->getSubjectDNProps('id-at-postalAddress')[0];
        $this->assertSame($expected[0], "$actual[0]");
        $this->assertSame($expected[1], "$actual[1]");
        $this->assertSame($expected[2], "$actual[2]");
        $this->assertSame($expected[3], "$actual[3]");

        $expected = 'C = PL, O = Urz\C4\85d Miasta Gdyni, serialNumber = PESEL: 61060603118, CN = Jerzy Przeworski, postalAddress = #30460C22416C2E204D6172737A61C5826B61205069C582737564736B6965676F2035322F35340C0D38312D333832204764796E69610C06506F6C736B610C09706F6D6F72736B6965, GN = Jerzy, SN = Przeworski';
        $this->assertEquals($expected, $x509->getSubjectDN(X509::DN_STRING));
    }

    public function testStrictComparison(): void
    {
        X509::addCA('-----BEGIN CERTIFICATE-----
MIIEbDCCA1SgAwIBAgIUJguKOMpJm/yRMDlMOW04NV0YPXowDQYJKoZIhvcNAQEF
BQAwYTELMAkGA1UEBhMCUEwxNzA1BgNVBAoTLkNaaUMgQ2VudHJhc3QgU0EgdyBp
bWllbml1IE1pbmlzdHJhIEdvc3BvZGFya2kxGTAXBgNVBAMTEENaaUMgQ2VudHJh
c3QgU0EwHhcNMDkwNDI5MTE1MzIxWhcNMTMxMjEzMjM1OTU5WjBzMQswCQYDVQQG
EwJQTDEoMCYGA1UEChMfS3Jham93YSBJemJhIFJvemxpY3plbmlvd2EgUy5BLjEk
MCIGA1UEAxMbQ09QRSBTWkFGSVIgLSBLd2FsaWZpa293YW55MRQwEgYDVQQFEwtO
ciB3cGlzdTogNjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAIjNy3EL
oK0uKTqAJokiP8VIxER/0OfwhY4DBhJGW38W6Pfema8iUs4net0NgoIeDpMQ8IHj
FDSKkSaRkyL5f7PgvqBwzKe0HD1Duf9G/Lr2lu/J4QUMF3rqKaMRipXKkkEoKrub
Qe41/mPiPXeClNswNQUEyInqWpfWNncU8AIs2GKIFTfSNqK4PgWOY1kG9MYfoNVr
74dhejv7yHexEw9eAIcM1fIkEEq0vWIOjRtBXBAuWtUyD8iSeBs4nIN+614pHIjv
ncHxG7xTDbmOAVZFgGZ8Hk5CUseAtTpazQNdU66XRUuCj4km01L4wsfZ1X8tfYQA
6msMRYj+F7hLtoECAwEAAaOCAQgwggEEMA8GA1UdEwEB/wQFMAMBAf8wgY4GA1Ud
IwSBhjCBg4AU2a7r85Cp1iJNW0Ca1LR6VG3996ShZaRjMGExCzAJBgNVBAYTAlBM
MTcwNQYDVQQKEy5DWmlDIENlbnRyYXN0IFNBIHcgaW1pZW5pdSBNaW5pc3RyYSBH
b3Nwb2RhcmtpMRkwFwYDVQQDExBDWmlDIENlbnRyYXN0IFNBggQ9/0sQMDEGA1Ud
IAEB/wQnMCUwIwYEVR0gADAbMBkGCCsGAQUFBwIBFg13d3cubmNjZXJ0LnBsMA4G
A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU3TGldJXipN4oGS3ZYmnBDMFs8gIwDQYJ
KoZIhvcNAQEFBQADggEBAJrkn3XycfimT5C6D+lYvQNB4/X44KZRhxhnplMOdr/V
3O13oJA/G2SkVaRZS1Rqy01vC9H3YSFfYnjFXJTOXldzodwszHEcGLHF/3JazHI9
BTpP1F4oFyd0Un/wkp1usGU4e1riU5RAlSp8YcMX3q+nOqyCh0JsxnP7LjauHkE3
KZ1RuBDZYbsYOwkAKjHax8srKugdWtq4sMNcqpxGFUah/4uLQn6hD4jeRpP4VGDv
HZDmxaIoJdmCxfn9XeIS5PcZR+mHHkUOIhYLnfdUp/T3Yxxo+XrrTckC6AjtsL5/
OA0vBLngVqqeuzVf0tUhcrCwPKQo5rKoakbApeXrows=
-----END CERTIFICATE-----');

        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIFzzCCBLegAwIBAgIDAfdlMA0GCSqGSIb3DQEBBQUAMHMxCzAJBgNVBAYTAlBM
MSgwJgYDVQQKDB9LcmFqb3dhIEl6YmEgUm96bGljemVuaW93YSBTLkEuMSQwIgYD
VQQDDBtDT1BFIFNaQUZJUiAtIEt3YWxpZmlrb3dhbnkxFDASBgNVBAUTC05yIHdw
aXN1OiA2MB4XDTExMTEwOTA2MDAwMFoXDTEzMTEwOTA2MDAwMFowgdkxCzAJBgNV
BAYTAlBMMRwwGgYDVQQKDBNVcnrEhWQgTWlhc3RhIEdkeW5pMRswGQYDVQQFExJQ
RVNFTDogNjEwNjA2MDMxMTgxGTAXBgNVBAMMEEplcnp5IFByemV3b3Jza2kxTzBN
BgNVBBAwRgwiQWwuIE1hcnN6YcWCa2EgUGnFgnN1ZHNraWVnbyA1Mi81NAwNODEt
MzgyIEdkeW5pYQwGUG9sc2thDAlwb21vcnNraWUxDjAMBgNVBCoMBUplcnp5MRMw
EQYDVQQEDApQcnpld29yc2tpMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCM
m5vjGqHPthJCMqKpqssSISRos0PYDTcEQzyyurfX67EJWKtZj6HNwuDMEGJ02iBN
ZfjUl7r8dIi28bSKhNlsfycXZKYRcIjp0+r5RqtR2auo9GQ6veKb61DEAGIqaR+u
LLcJVTHCu0w9oXLGbRlGth5eNoj03CxXVAH2IfhbNwIDAQABo4IChzCCAoMwDAYD
VR0TAQH/BAIwADCCAUgGA1UdIAEB/wSCATwwggE4MIIBNAYJKoRoAYb3IwEBMIIB
JTCB3QYIKwYBBQUHAgIwgdAMgc1EZWtsYXJhY2phIHRhIGplc3Qgb8Wbd2lhZGN6
ZW5pZW0gd3lkYXdjeSwgxbxlIHRlbiBjZXJ0eWZpa2F0IHpvc3RhxYIgd3lkYW55
IGpha28gY2VydHlmaWthdCBrd2FsaWZpa293YW55IHpnb2RuaWUgeiB3eW1hZ2Fu
aWFtaSB1c3Rhd3kgbyBwb2RwaXNpZSBlbGVrdHJvbmljem55bSBvcmF6IHRvd2Fy
enlzesSFY3ltaSBqZWogcm96cG9yesSFZHplbmlhbWkuMEMGCCsGAQUFBwIBFjdo
dHRwOi8vd3d3Lmtpci5jb20ucGwvY2VydHlmaWthY2phX2tsdWN6eS9wb2xpdHlr
YS5odG1sMAkGA1UdCQQCMAAwIQYDVR0RBBowGIEWai5wcnpld29yc2tpQGdkeW5p
YS5wbDAOBgNVHQ8BAf8EBAMCBkAwgZ4GA1UdIwSBljCBk4AU3TGldJXipN4oGS3Z
YmnBDMFs8gKhd6R1MHMxCzAJBgNVBAYTAlBMMSgwJgYDVQQKDB9LcmFqb3dhIEl6
YmEgUm96bGljemVuaW93YSBTLkEuMSQwIgYDVQQDDBtDT1BFIFNaQUZJUiAtIEt3
YWxpZmlrb3dhbnkxFDASBgNVBAUTC05yIHdwaXN1OiA2ggJb9jBIBgNVHR8EQTA/
MD2gO6A5hjdodHRwOi8vd3d3Lmtpci5jb20ucGwvY2VydHlmaWthY2phX2tsdWN6
eS9DUkxfT1pLMzIuY3JsMA0GCSqGSIb3DQEBBQUAA4IBAQBYPIqnAreyeql7/opJ
jcar/qWZy9ruhB2q0lZFsJOhwgMnbQXzp/4vv93YJqcHGAXdHP6EO8FQX47mjo2Z
KQmi+cIHJHLONdX/3Im+M17V0iNAh7Z1lOSfTRT+iiwe/F8phcEaD5q2RmvYusR7
zXZq/cLL0If0hXoPZ/EHQxjN8pxzxiUx6bJAgturnIMEfRNesxwghdr1dkUjOhGL
f3kHVzgM6j3VAM7oFmMUb5y5s96Bzl10DodWitjOEH0vvnIcsppSxH1C1dCAi0o9
f/1y2XuLNhBNHMAyTqpYPX8Yvav1c+Z50OMaSXHAnTa20zv8UtiHbaAhwlifCelU
Mj93
-----END CERTIFICATE-----');
        $this->assertFalse($x509->validateSignature());
    }

    public function testMakeCAWithKeyWhoseDERLooksLikePEM(): void
    {
        // the key's DER ends in "\n-a-", which looks like a PEM footer
        $key = EC::loadPublicKey('-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAYs0HIKbQTHBdj22aDVfgbfrnrPwVZTp6H8VkRwotYS0=
-----END PUBLIC KEY-----');
        $this->assertStringEndsWith("\n-a-", $key->toString('PKCS8', ['binary' => true]));
        $ca = new X509($key);
        $ca->setDN('CN=Test CA');
        $ca->makeCA();
        $this->assertTrue($ca->hasExtension('id-ce-subjectKeyIdentifier'));
    }

    public function testMakeCAOverridesCAFalse(): void
    {
        $key = EC::createKey('ed25519');
        $x509 = new X509($key->getPublicKey());
        $x509->setDN(['commonName' => 'ca']);
        $x509->setExtension('id-ce-basicConstraints', ['cA' => false, 'pathLenConstraint' => 2]);
        $x509->makeCA();
        $key->sign($x509);

        $basicConstraints = X509::load("$x509")->getExtension('id-ce-basicConstraints')['extnValue'];
        $this->assertTrue($basicConstraints['cA']->value);
        $this->assertSame('2', (string) $basicConstraints['pathLenConstraint']);
    }

    // fixed by #1104
    public function testMultipleDomainNames(): void
    {
        $privatekey = RSA::createKey(512)
            ->withPadding(RSA::SIGNATURE_PKCS1)
            ->withHash('sha1');
        $publickey = $privatekey->getPublicKey();

        $x509 = new X509($publickey);
        $x509->addDomains('example.com', 'example.net');
        $privatekey->sign($x509);

        $x509 = X509::load("$x509");
        $this->assertSame('CN = example.com', $x509->getSubjectDN());
        $san = $x509->getExtension('id-ce-subjectAltName')['extnValue'];
        $this->assertInstanceOf(Constructed::class, $san);
        $this->assertSame([['dNSName' => 'example.com'], ['dNSName' => 'example.net']], $san->toArray(true));
    }

    public function testRepeatedSubjectAltNameAdditions(): void
    {
        $key = EC::createKey('ed25519');
        $x509 = new X509($key->getPublicKey());
        $x509->addDomains('a.example.com');
        $x509->addDomains('b.example.com', 'c.example.com');
        $x509->addIPAddresses('192.0.2.1');
        $key->sign($x509);

        // the subjectAltName extension of a loaded certificate is decoded vs being the array setExtension() was given
        $x509 = X509::load("$x509");
        $x509->addDomains('d.example.com');
        $x509->addIPAddresses('192.0.2.2');
        $key->sign($x509);

        $san = X509::load("$x509")->getExtension('id-ce-subjectAltName')['extnValue'];
        $this->assertInstanceOf(Constructed::class, $san);
        $names = [];
        foreach ($san as $name) {
            $names[] = isset($name['dNSName']) ? (string) $name['dNSName'] : (string) $name['iPAddress'];
        }
        $this->assertSame(['a.example.com', 'b.example.com', 'c.example.com', '192.0.2.1', 'd.example.com', '192.0.2.2'], $names);
    }

    public function testUtcTimeWithoutSeconds(): void
    {
        $test = '-----BEGIN CERTIFICATE-----
MIIGFDCCBPygAwIBAgIDKCHVMA0GCSqGSIb3DQEBBQUAMIHcMQswCQYDVQQGEwJVUzEQMA4GA1UE
CBMHQXJpem9uYTETMBEGA1UEBxMKU2NvdHRzZGFsZTElMCMGA1UEChMcU3RhcmZpZWxkIFRlY2hu
b2xvZ2llcywgSW5jLjE5MDcGA1UECxMwaHR0cDovL2NlcnRpZmljYXRlcy5zdGFyZmllbGR0ZWNo
LmNvbS9yZXBvc2l0b3J5MTEwLwYDVQQDEyhTdGFyZmllbGQgU2VjdXJlIENlcnRpZmljYXRpb24g
QXV0aG9yaXR5MREwDwYDVQQFEwgxMDY4ODQzNTAcFwsxNDAxMDcwMDAwWhcNMTYwNDAxMDcwMDAw
WjCB6zETMBEGCysGAQQBgjc8AgEDEwJVUzEYMBYGCysGAQQBgjc8AgECEwdBcml6b25hMR0wGwYD
VQQPExRQcml2YXRlIE9yZ2FuaXphdGlvbjEUMBIGA1UEBRMLUi0xNzI0NzQxLTYxCzAJBgNVBAYT
AlVTMRAwDgYDVQQIEwdBcml6b25hMRMwEQYDVQQHEwpTY290dHNkYWxlMSQwIgYDVQQKExtTdGFy
ZmllbGQgVGVjaG5vbG9naWVzLCBMTEMxKzApBgNVBAMTInZhbGlkLnNmaS5jYXRlc3Quc3RhcmZp
ZWxkdGVjaC5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCt1LHQOza9tkKxwGL+
/yKi/Fe5HM0sjvcM4ic1XVrvpewa4P/04IzGSjIGO3CXaSArxQMSzsTt2dcO9tSJ1Zk8c9NZXM8e
Vqx92iTMEf9OQcubWpzWmrPc3TAFhbVnfEmCptsXEgtxbAIbntrNeDk/hBPdl4DYFYRdm3ZTk4JM
If/quDZe5Oti53J0UsxWXSSoqKyPNdb671Q+OTQfSDj7kVF4+Ri3FIeAV16d2UnpBW1bgNqA5yIT
RskHE4bX98HDNHUTHioHpgA+fXfejWkGB/0FQN4HbZcysYHhf1L5cWBtz9w5J00YmjM5fzWvTc3U
UF9ou7m7JE4aqEbNOWb9AgMBAAGjggHOMIIByjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIF
oDAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwLQYDVR0RBCYwJIIidmFsaWQuc2ZpLmNh
dGVzdC5zdGFyZmllbGR0ZWNoLmNvbTAdBgNVHQ4EFgQUcO+QEqZcHphPW9szww9ty+1AGmQwHwYD
VR0jBBgwFoAUSUtSJ9EbvPKhIWpie1FCeorX1VYwOAYDVR0fBDEwLzAtoCugKYYnaHR0cDovL2Ny
bC5zdGFyZmllbGR0ZWNoLmNvbS9zZnMzLTAuY3JsMIGNBggrBgEFBQcBAQSBgDB+MCoGCCsGAQUF
BzABhh5odHRwOi8vb2NzcC5zdGFyZmllbGR0ZWNoLmNvbS8wUAYIKwYBBQUHMAKGRGh0dHA6Ly9j
ZXJ0aWZpY2F0ZXMuc3RhcmZpZWxkdGVjaC5jb20vcmVwb3NpdG9yeS9zZl9pbnRlcm1lZGlhdGUu
Y3J0MFIGA1UdIARLMEkwRwYLYIZIAYb9bgEHFwMwODA2BggrBgEFBQcCARYqaHR0cDovL2NlcnRz
LnN0YXJmaWVsZHRlY2guY29tL3JlcG9zaXRvcnkvMA0GCSqGSIb3DQEBBQUAA4IBAQAViYkLUjQk
xWRmZl4DutL0/9/wJSURcJ1qunLP+TImJFp0A9RE/MNKZOmQoAEoH6hMg7FL4etkvTcnruTdcx+3
mvqYiECUiUEx6pkx3dmkYgZACEuk2nfyJ0MkV/zwzqmI8aV+kunpOQv93aePZbrBgaAzkE8jDlEx
td7c4pE7JF40jxmvDwjZHwpyNDULreGtFBij7JcWJCfihM3uetqrao0kOoeih1PQyJXtz2RldhFY
s6Jdk3ILYv+84t5UMO+aS9nVBXIcbgaGjIMZjHDgR/tE9FKFB66k8UTDzAwwEs38VV24zx6hlOzT
F7xAUxmPUnNb2teatMf2Rmj0fs+d
-----END CERTIFICATE-----
';

        $cert = X509::load($test);

        $this->assertSame('2014-01-07 00:00:00', (string) $cert['tbsCertificate']['validity']['notBefore']['utcTime']);
        $this->assertSame('2016-04-01 07:00:00', (string) $cert['tbsCertificate']['validity']['notAfter']['utcTime']);
    }

    public function testValidateURL(): void
    {
        $test = '-----BEGIN CERTIFICATE-----
MIIEgDCCA2igAwIBAgIIPUwrl6kGL2QwDQYJKoZIhvcNAQELBQAwSTELMAkGA1UE
BhMCVVMxEzARBgNVBAoTCkdvb2dsZSBJbmMxJTAjBgNVBAMTHEdvb2dsZSBJbnRl
cm5ldCBBdXRob3JpdHkgRzIwHhcNMTcxMDI0MDkwMjMxWhcNMTcxMjI5MDAwMDAw
WjBoMQswCQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZvcm5pYTEWMBQGA1UEBwwN
TW91bnRhaW4gVmlldzETMBEGA1UECgwKR29vZ2xlIEluYzEXMBUGA1UEAwwOd3d3
Lmdvb2dsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDwFKTU
FgOf1beWoPUuJu8kbwmPBEAPIl933guV6XV54V0rtcc61DZplOzJO4uEyzcGxVqE
A9hKr0CAM/6jBQGZrKm5u6SyqXMPo3qEH2AxsbTx2eIeRIiAt3bDTq2eCilxyM/m
qOvEWAlXPPBFs2B7OBth0xuaSW8+XkNx5ZHIJrNqvh/6INbMVMRzRdQkxz72fiWn
fgtPAC4tBywmzUYTiboJW7poYqIZIxEZCKN0NdzKNOzKpIS1MByByQZECYDCsLVi
gkAuBdo4tT1QNU6KIqKvV716PhQU/ynQA/o7uzjgxO2p/KwaZyD/pihdfLv62qLg
jDBJMU9AfUCWxPmpAgMBAAGjggFLMIIBRzAdBgNVHSUEFjAUBggrBgEFBQcDAQYI
KwYBBQUHAwIwGQYDVR0RBBIwEIIOd3d3Lmdvb2dsZS5jb20waAYIKwYBBQUHAQEE
XDBaMCsGCCsGAQUFBzAChh9odHRwOi8vcGtpLmdvb2dsZS5jb20vR0lBRzIuY3J0
MCsGCCsGAQUFBzABhh9odHRwOi8vY2xpZW50czEuZ29vZ2xlLmNvbS9vY3NwMB0G
A1UdDgQWBBQAl7IbLVzwRb/SsW5jI3gdi7YCqjAMBgNVHRMBAf8EAjAAMB8GA1Ud
IwQYMBaAFErdBhYbvPZotXb1gba7Yhq6WoEvMCEGA1UdIAQaMBgwDAYKKwYBBAHW
eQIFATAIBgZngQwBAgIwMAYDVR0fBCkwJzAloCOgIYYfaHR0cDovL3BraS5nb29n
bGUuY29tL0dJQUcyLmNybDANBgkqhkiG9w0BAQsFAAOCAQEAYJ+3TXE7etCjkLEE
/CN1BKGQVkYoCshZS3FkX8vUBP2orgvu9VGiLN9lb8+LMO+uNMVf+PLNsTP3lQ0q
oFzpU8xsv/87L7UcJoCge2ZR4kANgjmJ12TG7dCcPpbH2qu7Y8wnWubik5U68gsI
Qopg3hKg24p645o4exwsd/lOrsqh3vPorwZwU2Ekd2wKdxBID3puQA1jvWOBUcJI
Oe2K7+R2Cf6p8bYmm3OABuYkvO8D+u8gIdIO5cP+ic+SDOGVNJaT949YPes/S99R
9NQRFKcjEPl1UYh5bpPTKYzS7cTcDYG6xvbtG/XKEsK5U9UggzY6PCOPDDYpF+rq
C47x9g==
-----END CERTIFICATE-----';

        $x509 = X509::load($test);

        $this->assertTrue($x509->validateURL('https://www.google.com'));
    }

    #[Group('github1213')]
    public function testValidateSignatureWithoutKeyIdentifier(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIDATCCAmqgAwIBAgICApowDQYJKoZIhvcNAQEFBQAwdzELMAkGA1UEBhMCVUsx
DzANBgNVBAgMBkxvbmRvbjEPMA0GA1UEBwwGTG9uZG9uMQwwCgYDVQQKDANNUFMx
DDAKBgNVBAsMA0RldjENMAsGA1UEAwwEdGVzdDEbMBkGCSqGSIb3DQEJARYMZGVr
aUBtcHMuY29tMB4XDTE3MTEyNDE4MzE0MFoXDTE4MTEyNDE4MzE0MFowYTELMAkG
A1UEBhMCVUsxDzANBgNVBAgMBkxvbmRvbjEPMA0GA1UEBwwGTG9uZG9uMQwwCgYD
VQQKDANNUFMxETAPBgNVBAsMCERldi90ZXN0MQ8wDQYDVQQDDAZ0ZXN0MDEwgZ8w
DQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAJ6+ydLXtjwbKhUBIodrm9Zq5yhhfMUM
IDhpcEZ2PAWWUiwKZOo9eyXGAv4LnpvDcX5GzThqI1g3/rcPjgBMOB8bcuQA6RE0
I9Jcf3YHbg/ednp7Q2X/zqUW+QUd01VfG8OJiRvO/4WKJTdQMU7/DKAv5WScIa4c
0b11X4iiLUVvAgMBAAGjgbEwga4wgZMGA1UdIwSBizCBiKF7pHkwdzELMAkGA1UE
BhMCVUsxDzANBgNVBAgMBkxvbmRvbjEPMA0GA1UEBwwGTG9uZG9uMQwwCgYDVQQK
DANNUFMxDDAKBgNVBAsMA0RldjENMAsGA1UEAwwEdGVzdDEbMBkGCSqGSIb3DQEJ
ARYMZGVraUBtcHMuY29tggkA+Fj4n7pGuRMwCQYDVR0TBAIwADALBgNVHQ8EBAMC
BPAwDQYJKoZIhvcNAQEFBQADgYEAK0s83KbLM0OSj93/aly7UZHKGY3R/XhBNcsQ
3fcxzX6VX8naJpqfK9kM5Ry9IBnqu6LwCnk18kqt6V6PSjqQ3gj9S3x8znTMdus1
xraMNBOqRrn9quWCGEQt/iBrXHZ8zCdb4a+Eb5Jhz6/qK00KVufxw67fhuvhsjjv
nnA8of4=
-----END CERTIFICATE-----');

        $authorityKeyIdentifier = $x509->getExtension('id-ce-authorityKeyIdentifier');
        $this->assertNotNull($authorityKeyIdentifier);
        $this->assertFalse(isset($authorityKeyIdentifier['extnValue']['keyIdentifier']));

        X509::addCA('-----BEGIN CERTIFICATE-----
MIIDITCCAoqgAwIBAgIJAPhY+J+6RrkTMA0GCSqGSIb3DQEBBQUAMHcxCzAJBgNV
BAYTAlVLMQ8wDQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxvbmRvbjEMMAoGA1UE
CgwDTVBTMQwwCgYDVQQLDANEZXYxDTALBgNVBAMMBHRlc3QxGzAZBgkqhkiG9w0B
CQEWDGRla2lAbXBzLmNvbTAeFw0xNzExMjQxODI3NDlaFw0xODExMjQxODI3NDla
MHcxCzAJBgNVBAYTAlVLMQ8wDQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxvbmRv
bjEMMAoGA1UECgwDTVBTMQwwCgYDVQQLDANEZXYxDTALBgNVBAMMBHRlc3QxGzAZ
BgkqhkiG9w0BCQEWDGRla2lAbXBzLmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAw
gYkCgYEA022CwduFLxKCwwKp2WTTpBu1vhcVywOAW0rNIfuSa7XsYyX5rCSScE4d
YW8hUgWbZSoJMk1s1omZarmwMAIeknpigZSKWUhEJF3IVnc1tW3mGaSAEvKg6r4g
unKttJV2aDW8w3Ew2qzP0G8sJwMX7y49XQumG5IgpuVXkiydTwsCAwEAAaOBtDCB
sTCBkwYDVR0jBIGLMIGIoXukeTB3MQswCQYDVQQGEwJVSzEPMA0GA1UECAwGTG9u
ZG9uMQ8wDQYDVQQHDAZMb25kb24xDDAKBgNVBAoMA01QUzEMMAoGA1UECwwDRGV2
MQ0wCwYDVQQDDAR0ZXN0MRswGQYJKoZIhvcNAQkBFgxkZWtpQG1wcy5jb22CCQD4
WPifuka5EzAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIE8DANBgkqhkiG9w0BAQUF
AAOBgQBNhIESJpRiYBPDdIsdfOyuclzmN+5KHXicAXN4WXFiYgVQhML44Vb7Macb
X5ZBGsa3olRvoKrhg8ian7NyfRviAk0iO8EAAFCeeYHPN6bbloGfUcuf72P8576w
HI8pYRZmT7tKW3HxlZLJGGVo5CgBawdiWngK5v+LwWiNRTqxJA==
-----END CERTIFICATE-----');

        X509::setTargetValidationDate(null);
        $this->assertTrue($x509->validateSignature());
    }

    #[Group('github1213')]
    public function testValidateSignatureSelfSignedWithoutKeyIdentifier(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIDITCCAoqgAwIBAgIJAPhY+J+6RrkTMA0GCSqGSIb3DQEBBQUAMHcxCzAJBgNV
BAYTAlVLMQ8wDQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxvbmRvbjEMMAoGA1UE
CgwDTVBTMQwwCgYDVQQLDANEZXYxDTALBgNVBAMMBHRlc3QxGzAZBgkqhkiG9w0B
CQEWDGRla2lAbXBzLmNvbTAeFw0xNzExMjQxODI3NDlaFw0xODExMjQxODI3NDla
MHcxCzAJBgNVBAYTAlVLMQ8wDQYDVQQIDAZMb25kb24xDzANBgNVBAcMBkxvbmRv
bjEMMAoGA1UECgwDTVBTMQwwCgYDVQQLDANEZXYxDTALBgNVBAMMBHRlc3QxGzAZ
BgkqhkiG9w0BCQEWDGRla2lAbXBzLmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAw
gYkCgYEA022CwduFLxKCwwKp2WTTpBu1vhcVywOAW0rNIfuSa7XsYyX5rCSScE4d
YW8hUgWbZSoJMk1s1omZarmwMAIeknpigZSKWUhEJF3IVnc1tW3mGaSAEvKg6r4g
unKttJV2aDW8w3Ew2qzP0G8sJwMX7y49XQumG5IgpuVXkiydTwsCAwEAAaOBtDCB
sTCBkwYDVR0jBIGLMIGIoXukeTB3MQswCQYDVQQGEwJVSzEPMA0GA1UECAwGTG9u
ZG9uMQ8wDQYDVQQHDAZMb25kb24xDDAKBgNVBAoMA01QUzEMMAoGA1UECwwDRGV2
MQ0wCwYDVQQDDAR0ZXN0MRswGQYJKoZIhvcNAQkBFgxkZWtpQG1wcy5jb22CCQD4
WPifuka5EzAMBgNVHRMEBTADAQH/MAsGA1UdDwQEAwIE8DANBgkqhkiG9w0BAQUF
AAOBgQBNhIESJpRiYBPDdIsdfOyuclzmN+5KHXicAXN4WXFiYgVQhML44Vb7Macb
X5ZBGsa3olRvoKrhg8ian7NyfRviAk0iO8EAAFCeeYHPN6bbloGfUcuf72P8576w
HI8pYRZmT7tKW3HxlZLJGGVo5CgBawdiWngK5v+LwWiNRTqxJA==
-----END CERTIFICATE-----');

        $authorityKeyIdentifier = $x509->getExtension('id-ce-authorityKeyIdentifier');
        $this->assertNotNull($authorityKeyIdentifier);
        $this->assertFalse(isset($authorityKeyIdentifier['extnValue']['keyIdentifier']));

        X509::setTargetValidationDate(null);
        $this->assertTrue($x509->validateSignature(false));
    }

    #[Group('github1243')]
    public function testExtensionRemoval(): void
    {
        // Load the CA and its private key.
        $pemcakey = '-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQCpKtNFBdtRd8eFcq7L7RxvkeeUFcc4QDY6rLDJUpPGp1qL9L7p
l+rK0L66TGSs+wZTM4awDP2d75HZG2/9LOX5Xy4oAb7aS2PiLDQmVa81t1sA42bs
3UBxak9w4jcj623gesDG6dN1sFpqVq9/Z4JOnPJu1PXzwcuj3t7J5QLFSwIDAQAB
AoGBAI8/vHeOZhGupD3Uxz/YIWQ44Sj86B4yAbnd0jYovwpRXNN3BNM52ZC1A00u
s3Hnf4uk7kDWP00mORLnsQVqp7IKMznTHyvBJ/uA5vipXc0fmpmmPLjy6Sh071Co
0iTYFUDu3dlPi6UEgQ6ZjgXmHdeTRA/YuH/70sqKjLjkYRbBAkEA3oRoMdJjJAm4
+XY3+1Ulc2qTHkecsTOON0Reta9THws4ibtKIP89aBUthz1XGLm9mUtWu49kQXht
o1FtFLhLtQJBAMKfUurb075FQIRl6KsRJilCWVJSplf0szvKWm40uDXYmFlj7D7J
bEdbVBWdfBi9SNzZrLAThjfxwdBsr+DjbP8CQQCeft+cxUfazpYUErHTcxXG/R2n
jsi8q4VcNnXjoetqDFsMN/yYPlYmAhe44edc9EhpnXE9DekSfU5S61fwT0mVAkAm
keSg3sfr4VWT545guJlTe+6vvelxbPFIXCXnyVLoePBYZtEe8FQhIBxd3EQHsxuJ
iSoMCxKCa8r5P1DrxKaJAkBBP87OdahRq0CBQjTFg0wmPs66PoTXA4hZvSxV77CO
tMPj6Pas7Muejogm6JkmxXC/uT6Tzfknd0B3XSmtDzGL
-----END RSA PRIVATE KEY-----';
        $cakey = PublicKeyLoader::load($pemcakey);
        $this->assertInstanceOf(RSA\PrivateKey::class, $cakey);
        $cakey = $cakey
            ->withPadding(RSA::SIGNATURE_PKCS1)
            ->withHash('sha1');
        $pemca = '-----BEGIN CERTIFICATE-----
MIICADCCAWmgAwIBAgIUJXQulcz5xkTam8UGC/yn6iVaiWwwDQYJKoZIhvcNAQEF
BQAwHDEaMBgGA1UECgwRcGhwc2VjbGliIGRlbW8gQ0EwHhcNMTgwMTIxMTc0NzM0
WhcNMTkwMTIxMTc0NzM0WjAcMRowGAYDVQQKDBFwaHBzZWNsaWIgZGVtbyBDQTCB
nzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAqSrTRQXbUXfHhXKuy+0cb5HnlBXH
OEA2OqywyVKTxqdai/S+6ZfqytC+ukxkrPsGUzOGsAz9ne+R2Rtv/Szl+V8uKAG+
2ktj4iw0JlWvNbdbAONm7N1AcWpPcOI3I+tt4HrAxunTdbBaalavf2eCTpzybtT1
88HLo97eyeUCxUsCAwEAAaM/MD0wCwYDVR0PBAQDAgEGMA8GA1UdEwEB/wQFMAMB
Af8wHQYDVR0OBBYEFCS1BJ12nN8ObQWE4OgOOSH9DxTRMA0GCSqGSIb3DQEBBQUA
A4GBAHkSnlJnlkwDEUcENKWFZpfNgZu9HUvEuLDVOnhvsdd2MDr8EbVbgMHYNWnV
+ZOS/dqbuCd9Vd27JsBC2YHklaq9/V5zMbrEBiMLo5P5WL9qrz0qbmK/aruP+VX7
cKVMm1WnOQd4aQgCvzv2r7/gsdX++496vRpBMTfwa1qLBjG6
-----END CERTIFICATE-----';

        // Read the old certificate.
        X509::addCA($pemca);
        $cert = X509::load('-----BEGIN CERTIFICATE-----
MIIB+TCCAWKgAwIBAgIUW+D7X27oKXHaD6WqFjelccV+D4YwDQYJKoZIhvcNAQEF
BQAwHDEaMBgGA1UECgwRcGhwc2VjbGliIGRlbW8gQ0EwHhcNMTgwMTIxMTc0NzM0
WhcNMTkwMTIxMTc0NzM0WjA3MRwwGgYDVQQKDBNwaHBzZWNsaWIgZGVtbyBjZXJ0
MRcwFQYDVQQDDA53d3cuZ29vZ2xlLmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAw
gYkCgYEAqnB0IyO+O6RcZdZooFaMKY/ggeNPXW/EaLXdciHEnzxgbsVb1I5m5pwy
nZIf6RCHUsfOYdhTX/xQE8JOSkbDEYtKmrySxu+JpmR3qZPhL+4rJUJKCdI+9YbM
z1wiqQeHhVUTPiEvgdAzkzPXcrkLmpb1KV7VhKoQ4Z3swmJX528CAwEAAaMdMBsw
GQYDVR0RBBIwEIIOd3d3Lmdvb2dsZS5jb20wDQYJKoZIhvcNAQEFBQADgYEAV5W5
G9eY1SJiwIHMcd5Eo41w+bN69EqOJhTY28LQc/m9i+Fuc1J6nkwDMKCtEeEUyhjl
bEbVUszdgPQWON7Y2nS5OCb2BevxW8Xdf6gnf/PRRYmlZJgygwf0KpgSm5CxxsZW
Fqfy+n5VpXOdrjic4yZ52yS5sUaq05s6ZZvnmdU=
-----END CERTIFICATE-----');
        X509::setTargetValidationDate(null);
        $this->assertTrue($cert->validateSignature());
        $cert->setStartDate('-1 day');
        $cert->setEndDate('+2 years');
        $cert->removeExtension('id-ce-subjectAltName');
        $cert->addDomains('www.google.com');
        $cakey->sign($cert);

        $this->assertNotEmpty("$cert");
    }

    // this test will fail without an active internet connection
    public function testAuthorityInfoAccess(): void
    {
        X509::addCA('-----BEGIN CERTIFICATE-----
MIIDFjCCAf6gAwIBAgIBATANBgkqhkiG9w0BAQsFADAbMRkwFwYDVQQDDBBBSUEg
VGVzdCBSb290IENBMCAXDTI2MTEzMDAwMDAwMFoYDzk5OTkxMjMxMjM1OTU5WjAb
MRkwFwYDVQQDDBBBSUEgVGVzdCBSb290IENBMIIBIjANBgkqhkiG9w0BAQEFAAOC
AQ8AMIIBCgKCAQEA3pPOzc2Np4yOuoRjP1CgsxvUeweXQQQrZmfro1yZnVi0yHLY
ohvK53BsHWf889V9C1STO9imqRlWXkdAgTWyXZxigXYlnsAKx4207iroNT0u2AgY
h4ko+iUSVZDvxKnkSQkd45pTUnWzMg/sIY6xm1+G4A61O7eKQqXlDMfus9rASAOM
DOeUBwlY+XNmHLulRTh93avf9Aw0maDvNOS5Hg1GewTW3iEgPfOEVs68K7WhFsMx
pdlxjMZl/tG2UcN7Qgq6S4CaSZ0admjiZV2KTmnmH9fMmPbXYjcDfLgRtw4LNCeB
B1016blwC/6ZtOQagFQebeLNOrz0JlCXCoJlmQIDAQABo2MwYTAdBgNVHQ4EFgQU
vVkf43on+Nl1PJAnnvO+ynuPD9AwHwYDVR0jBBgwFoAUvVkf43on+Nl1PJAnnvO+
ynuPD9AwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcN
AQELBQADggEBAEBGwrwjJKd0Ghn67kXhTiCTWyjBr8c1ZieMVtXMBzOdxxIy4/I/
nr0altDVrNbckxBnHpLI5PMqWwHMFibLPi6sNqlgHjZoPt/Rty9SfMmXDmMPCGjp
rFUJGoErdoXS5JocuzGX2FO6ntbSKYWuef+bCKkE1k+HEmCuhMsM7FvFfsY5umy7
EvdQXm/h24lB4E2pFdVHcniVw1FMcuxM79+3jByI/+2gEasCVMNL2n6DoNE0VORP
GQF8Cav6UFjJeUTuyWNobjN+EOGCN5R07aY11aEIVKmesgGPy8mk+qkvqHCCo1pO
NRJ4ZFvOV5PmDp13GP+LD5MPnjUO4VSv/cQ=
-----END CERTIFICATE-----');

        // the root issued this intermediate, which isn't in the CA store, so validating the leaf needs
        // it fetched from the URL in the leaf's AIA extension
        $issuer = X509::load('-----BEGIN CERTIFICATE-----
MIIDHjCCAgagAwIBAgIBAjANBgkqhkiG9w0BAQsFADAbMRkwFwYDVQQDDBBBSUEg
VGVzdCBSb290IENBMCAXDTI2MTEzMDAwMDAwMFoYDzk5OTkxMjMxMjM1OTU5WjAj
MSEwHwYDVQQDDBhBSUEgVGVzdCBJbnRlcm1lZGlhdGUgQ0EwggEiMA0GCSqGSIb3
DQEBAQUAA4IBDwAwggEKAoIBAQC/rVt6HErSVGYvSYrktGwyLoouJTqgzP+PiMmG
1p3fewftZkbss4sWYE75QiLEOIgq+cJhP6QkUsaqPybMV0Mfh5QtbO2pGHOsM/Zc
nvOHVC0e/8/2z/9+XyYbPl3LOGLy26bf/PKr4ktkU0QKJqRqhmKdW/2VHhLz8UXS
taFRmuAtyFquMIMQjR9ePF/7aVc5VHBfZnhwBIs1HzSnOvwHzN4LWsL0kMZNU5Sa
PpbTnGbhnzc2G8GztRc+/LOqZeuA/2QGEucvf7C1TsHGOfxf4CVpqdu9S88gvNQK
Qxw8jiFLWN6b/GQLOlkndHRk4dNPPiW3MHyw+G2RRGy0KQNBAgMBAAGjYzBhMA8G
A1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBTp9xmbwRwR
QamMX20fLVLn8TrM8zAfBgNVHSMEGDAWgBS9WR/jeif42XU8kCee877Ke48P0DAN
BgkqhkiG9w0BAQsFAAOCAQEAwbRb/+sDuBJyOW6+SkaIsldTq8ds2wT42IO6TK/b
eNsHEnm2Xod2QLILRmwsJUP7okJU+DLiLBlekSm7t/d7EmFGCNgV21v6OPNdgmiw
QNgcHZ5V9q81+d9R+qDiI5gpKxFWFpFJRyimPohlsYk16OdiJVnwguwLEQ2/r7m0
YIg1PUjUi6Ao/OwikP6vPy9VD7yf+HtWzD+SvpT9NKrqjQMroSM/LKzTEZL7on7T
1Y0b76WSY+QUPvxUCI4DdHwd4gkxtbYT86+vY0iabtVEgq04f+YwHeVL8HjiQlKl
gwtZ9hOA+PM3349iTEy8DEd3dAsRu6MLehUym786N0HCuQ==
-----END CERTIFICATE-----');
        $key = PublicKeyLoader::load('-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAv61behxK0lRmL0mK5LRsMi6KLiU6oMz/j4jJhtad33sH7WZG
7LOLFmBO+UIixDiIKvnCYT+kJFLGqj8mzFdDH4eULWztqRhzrDP2XJ7zh1QtHv/P
9s//fl8mGz5dyzhi8tum3/zyq+JLZFNECiakaoZinVv9lR4S8/FF0rWhUZrgLcha
rjCDEI0fXjxf+2lXOVRwX2Z4cASLNR80pzr8B8zeC1rC9JDGTVOUmj6W05xm4Z83
NhvBs7UXPvyzqmXrgP9kBhLnL3+wtU7Bxjn8X+AlaanbvUvPILzUCkMcPI4hS1je
m/xkCzpZJ3R0ZOHTTz4ltzB8sPhtkURstCkDQQIDAQABAoIBAA4vZBjISBDtmOaw
0d6v695BMPiOHfBhXhwPKAuP+FIzaUhcUcKPMqt8LaQHN7T0p753H4zxuDH4Tpux
/ZWmSJaoV+LjupPmy3AH+W3B1VfOIY0M1U/DSrnIDLUmm1Y14lFtnYQv6f1RS484
FU3jWGF0zWQEDI3Q/QnrcLrRtnJS5oTxUSNo5fEnAjsxo9aJqjO1nhtHTWUqMquP
prkKczv5JPlBHWxXTPOmzlpXFmPOrV2HMlouZkWgt6yo4dDLT7u5bCrDZl/SIdhG
XkxpBv5XS+rapmTIV9H4ZNHNef+/qTM8WenSvzaXyT94gI+NyNNWthb+1FNlyAjA
2crKjsUCgYEA4YN1tqnc1Tm3p4JyM8loie5u5lxIAHWdijC8yjWGKr8NxPHi5WAl
Rdz8LvSaxXKJUWivQX3QM2X2SHqty17AAn0E0lh6uLM1ttzpkXArxx2tfQgUEUrK
4VVk2flJyV8OOHrLYwoQ2cZElKhs/+zArcJW41mqwOAgfH+fvCDOMh0CgYEA2Zbk
7qO4NzrI4rytQmBqnk4amYgGqLB9Fai3AuWFEeclCGhuQ0/O7t3wjMgxlG39Uu1J
9eJ7Rhh8/msciDjMST7AtjzjCsMUMefC56PKnb+qFjNckfgUWYLupsT27HtDRhLi
baywoyAPhUsHipCKcg6CUzkMqyoCeZAZUb1hzHUCgYEA3VDDbGGlnQjIyTcG1vX5
hywdYCv+aZ0D4APWs2f15OudGsP8VfmWesrWH0rkvZObWe6v2Ekd0+Nj4VusRiMV
sxt4aOp2fd86ftysyJPaEs54XXVZJGNPWfcRQ64YEO0dqqYwBmFxihe/ZFkqp7t0
mNJZrUNphWIv357sZ5eWZK0CgYBusgqDsXzddCWQ3EYUt7JmGPwFUaN5nFf2dd+t
NJEPO5WmgmJeEjMHaJehN5OpnI886gUvd2oZjgnA8UMRtjuPo8IstCsZZYdXoD2S
1MwWltRz+OtGQ3wu0aKR6zBnvInME31oKGuwgXYD7NjIUKJuRh1dM2/TgErEB2Aq
KnufpQKBgQCm+t1Ag5+l8wM7AgmgHk7PxcxaIT5lkVrBtltsn+e4PZIX6wYBxIIB
c2mSqcACvDmeKrYrwJpW/VvxMguu2N/YM+jI02udkSF+md8E6Iu0cVdfTKOLC9ng
lA0hIrEDiB6ihpC3f2lHgwEaRLh9D6whampzKI8LcPkZFXgjecw7iA==
-----END RSA PRIVATE KEY-----');
        $this->assertInstanceOf(RSA\PrivateKey::class, $key);

        $x509 = X509::load($this->getUntrustedAIACert());
        $x509->setIssuerDN($issuer->getSubjectDN(X509::DN_ARRAY));
        $x509->setExtension('id-pe-authorityInfoAccess', [[
            'accessMethod' => 'id-ad-caIssuers',
            'accessLocation' => ['uniformResourceIdentifier' => $this->startURLFetchServer('body', $issuer->toString(['binary' => true]))],
        ]]);
        $key->withPadding(RSA::SIGNATURE_PKCS1)->sign($x509);
        X509::setURLFetchCallback(static fn (): bool => true);

        X509::setRecurLimit(0);
        $this->assertFalse($x509->validateSignature());
        $this->assertValidationError($x509, ValidationErrorReason::RecursionLimitReached);

        X509::setRecurLimit(5);
        $this->assertTrue($x509->validateSignature());
        $this->assertNull($x509->getValidationError());
    }

    // the cert at a leaf's AIA URL can be a CA the store trusts without being the leaf's issuer. it
    // mustn't be fetched again and again, each time with a fresh timeout, for as long as it's served
    public function testAIACertThatIsntTheIssuerIsFetchedOnce(): void
    {
        // the root from testAuthorityInfoAccess(), which is trusted and is what the leaf's AIA URL serves
        $root = '-----BEGIN CERTIFICATE-----
MIIDFjCCAf6gAwIBAgIBATANBgkqhkiG9w0BAQsFADAbMRkwFwYDVQQDDBBBSUEg
VGVzdCBSb290IENBMCAXDTI2MTEzMDAwMDAwMFoYDzk5OTkxMjMxMjM1OTU5WjAb
MRkwFwYDVQQDDBBBSUEgVGVzdCBSb290IENBMIIBIjANBgkqhkiG9w0BAQEFAAOC
AQ8AMIIBCgKCAQEA3pPOzc2Np4yOuoRjP1CgsxvUeweXQQQrZmfro1yZnVi0yHLY
ohvK53BsHWf889V9C1STO9imqRlWXkdAgTWyXZxigXYlnsAKx4207iroNT0u2AgY
h4ko+iUSVZDvxKnkSQkd45pTUnWzMg/sIY6xm1+G4A61O7eKQqXlDMfus9rASAOM
DOeUBwlY+XNmHLulRTh93avf9Aw0maDvNOS5Hg1GewTW3iEgPfOEVs68K7WhFsMx
pdlxjMZl/tG2UcN7Qgq6S4CaSZ0admjiZV2KTmnmH9fMmPbXYjcDfLgRtw4LNCeB
B1016blwC/6ZtOQagFQebeLNOrz0JlCXCoJlmQIDAQABo2MwYTAdBgNVHQ4EFgQU
vVkf43on+Nl1PJAnnvO+ynuPD9AwHwYDVR0jBBgwFoAUvVkf43on+Nl1PJAnnvO+
ynuPD9AwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcN
AQELBQADggEBAEBGwrwjJKd0Ghn67kXhTiCTWyjBr8c1ZieMVtXMBzOdxxIy4/I/
nr0altDVrNbckxBnHpLI5PMqWwHMFibLPi6sNqlgHjZoPt/Rty9SfMmXDmMPCGjp
rFUJGoErdoXS5JocuzGX2FO6ntbSKYWuef+bCKkE1k+HEmCuhMsM7FvFfsY5umy7
EvdQXm/h24lB4E2pFdVHcniVw1FMcuxM79+3jByI/+2gEasCVMNL2n6DoNE0VORP
GQF8Cav6UFjJeUTuyWNobjN+EOGCN5R07aY11aEIVKmesgGPy8mk+qkvqHCCo1pO
NRJ4ZFvOV5PmDp13GP+LD5MPnjUO4VSv/cQ=
-----END CERTIFICATE-----';
        X509::addCA($root);

        // the leaf's issuer is "Untrusted CA", which isn't in the store and isn't what its AIA URL serves.
        // the server answers one request, so a second fetch is refused, but it's still a fetch
        $x509 = X509::load($this->getUntrustedAIACert());
        $x509->setExtension('id-pe-authorityInfoAccess', [[
            'accessMethod' => 'id-ad-caIssuers',
            'accessLocation' => ['uniformResourceIdentifier' => $this->startURLFetchServer('body', X509::load($root)->toString(['binary' => true]))],
        ]]);
        X509::setURLFetchCallback(function (string $host, string $ip, int $port, string $scheme): bool {
            $this->urlFetches[] = "$host:$port";
            return true;
        });

        $this->assertFalse($x509->validateSignature());
        $this->assertValidationError($x509, ValidationErrorReason::IssuerNotFound, 0, "isn't the issuer");
        $this->assertCount(1, $this->urlFetches);
        // the root was already in the CA store so it isn't added again
        self::requireInternals(X509::class);
        $this->assertCount(1, self::getVar(new X509(), 'CAs'));
    }

    public function testIssuerNeedsBasicConstraintsForKeyCertSign(): void
    {
        $cert = new X509();
        $cert->setExtension('id-ce-keyUsage', ['keyCertSign']);
        $this->assertFalse($cert->isIssuerOf($cert));

        $cert->setExtension('id-ce-basicConstraints', ['cA' => false]);
        $this->assertFalse($cert->isIssuerOf($cert));

        $cert->setExtension('id-ce-basicConstraints', ['cA' => true]);
        $this->assertTrue($cert->isIssuerOf($cert));
    }

    #[Group('github2605')]
    public function testIsIssuerOfSubjectKeyIdentifier(): void
    {
        $cert = new X509();
        $cert->setSubjectKeyIdentifier('zzz');
        $cert->setExtension('id-ce-keyUsage', ['digitalSignature']);
        $sid = CMS::createSIDRID($cert, CMS::KEY_ID);
        $this->assertTrue($cert->isIssuerOf($sid, ['digitalSignature']));
        $this->assertFalse($cert->isIssuerOf($sid, ['keyEncipherment']));

        $cert->setSubjectKeyIdentifier('yyy');
        $this->assertFalse($cert->isIssuerOf($sid, ['digitalSignature']));

        $cert->removeExtension('id-ce-subjectKeyIdentifier');
        $this->assertFalse($cert->isIssuerOf($sid, ['digitalSignature']));
    }

    public function testUndecodableExtensions(): void
    {
        // an extension that can't be decoded is an Element
        $undecodable = new Element("\x05\x00");
        $caKey = EC::createKey('Ed25519');
        $ca = new X509($caKey->getPublicKey());
        $ca->setDN('O=phpseclib CA');
        $ca->makeCA();
        $caKey->sign($ca);
        X509::addCA("$ca");

        $cert = new X509(EC::createKey('Ed25519')->getPublicKey());
        $cert->setSubjectDN('CN=example.com');
        $cert->setIssuerDN('O=phpseclib CA');
        $cert->setExtension('id-ce-subjectAltName', $undecodable);
        $caKey->sign($cert);
        $this->assertTrue($cert->validateSignature());
        $this->assertFalse($cert->validateURL('https://example.com'));

        $reasons = [
            'id-ce-cRLDistributionPoints' => ValidationErrorReason::RevocationStatusUnknown,
            'id-ce-authorityKeyIdentifier' => ValidationErrorReason::IssuerNotFound,
        ];
        foreach ($reasons as $name => $reason) {
            $cert->setExtension($name, $undecodable);
            $caKey->sign($cert);
            $this->assertFalse($cert->validateSignature());
            $this->assertValidationError($cert, $reason);
            $cert->removeExtension($name);
        }

        $ca->setExtension('id-ce-basicConstraints', $undecodable);
        $caKey->sign($ca);
        $this->assertFalse($ca->isIssuerOf($cert));
        // the basic constraints of a CA that was added with addCA() are only used for the path length
        X509::clearCAStore();
        X509::addCA("$ca");
        $caKey->sign($cert);
        $this->assertFalse($cert->validateSignature());

        X509::clearCAStore();
        $cert->setExtension('id-pe-authorityInfoAccess', $undecodable);
        $caKey->sign($cert);
        $this->assertFalse($cert->validateSignature());
        $this->assertValidationError($cert, ValidationErrorReason::IssuerNotFound, 0, 'id-pe-authorityInfoAccess');

        $ca->setExtension('id-ce-subjectKeyIdentifier', $undecodable);
        $caKey->sign($ca);
        $cert = new X509();
        $cert->copySigningX509Attributes($ca);
        $this->assertSame('O = phpseclib CA', $cert->getIssuerDN());
        $this->assertFalse($cert->hasExtension('id-ce-authorityKeyIdentifier'));
    }

    public function testAuthorityInfoAccessIssuerWithUndecodableExtensions(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA(null);
        X509::addCA($ca);
        X509::setURLFetchCallback(static fn (): bool => true);

        foreach (['id-ce-keyUsage', 'id-ce-basicConstraints'] as $name) {
            $intKey = EC::createKey('Ed25519');
            $int = new X509($intKey->getPublicKey());
            $int->setSubjectDN('CN=Sub CA');
            $int->setIssuerDN('O=Tenant A, CN=Tenant CA');
            $int->makeCA();
            $int->setExtension($name, new Element("\x04\x02\x05\x00"));
            $int->removeExtension('id-ce-authorityKeyIdentifier');
            $caKey->sign($int);

            $url = $this->startURLFetchServer('body', $int->toString(['binary' => true]));
            $this->assertFalse($this->createLeaf($intKey, 'CN=Sub CA', 'CN=svc', null, $url)->validateSignature());
        }
    }

    public function testAuthorityInfoAccessIssuerMustBeCA(): void
    {
        // a CA intermediate fetched through AIA can issue the leaf, but a non-CA one, keyCertSign
        // or not, can't
        $this->assertTrue($this->validateWithAIAIssuer(['cA' => true], ['keyCertSign']));
        $this->assertFalse($this->validateWithAIAIssuer(['cA' => false], ['keyCertSign']));
        $this->assertFalse($this->validateWithAIAIssuer(['cA' => false], ['digitalSignature']));
        $this->assertFalse($this->validateWithAIAIssuer(null, ['keyCertSign']));
        $this->assertFalse($this->validateWithAIAIssuer(null, null));
    }

    /**
     * validates a leaf whose issuer, issued by a CA in the CA store, has the given basicConstraints
     * and keyUsage and is only available through the leaf's AIA extension
     *
     * @param array{cA: bool}|null $basicConstraints
     * @param list<string>|null $keyUsage
     */
    private function validateWithAIAIssuer(?array $basicConstraints, ?array $keyUsage): bool
    {
        X509::clearCAStore();
        $rootKey = EC::createKey('Ed25519');
        $root = new X509($rootKey->getPublicKey());
        $root->setDN('CN=Root');
        $root->makeCA();
        $rootKey->sign($root);
        X509::addCA("$root");

        $issuerKey = EC::createKey('Ed25519');
        $issuer = new X509($issuerKey->getPublicKey());
        $issuer->setSubjectDN('CN=Issuer');
        $issuer->setIssuerDN('CN=Root');
        if (isset($basicConstraints)) {
            $issuer->setExtension('id-ce-basicConstraints', $basicConstraints);
        }
        if (isset($keyUsage)) {
            $issuer->setExtension('id-ce-keyUsage', $keyUsage);
        }
        $rootKey->sign($issuer);

        $leaf = new X509(EC::createKey('Ed25519')->getPublicKey());
        $leaf->setSubjectDN('CN=leaf.example');
        $leaf->setIssuerDN('CN=Issuer');
        $leaf->setExtension('id-pe-authorityInfoAccess', [[
            'accessMethod' => 'id-ad-caIssuers',
            'accessLocation' => ['uniformResourceIdentifier' => $this->startURLFetchServer('body', X509::load("$issuer")->toString(['binary' => true]))],
        ]]);
        $issuerKey->sign($leaf);
        X509::setURLFetchCallback(static fn (): bool => true);

        $result = X509::load("$leaf")->validateSignature();
        X509::clearCAStore();
        return $result;
    }

    public function testFetchedIssuersAreRevalidated(): void
    {
        // an issuer downloaded via the authority info access extension isn't added to the CA store,
        // where it'd be trusted without its dates being checked again, but it isn't downloaded again either
        $rootKey = EC::createKey('Ed25519');
        $root = new X509($rootKey->getPublicKey());
        $root->setDN('CN=Root');
        $root->makeCA();
        $rootKey->sign($root);
        X509::addCA("$root");

        $issuerKey = EC::createKey('Ed25519');
        $issuer = new X509($issuerKey->getPublicKey());
        $issuer->setSubjectDN('CN=Issuer');
        $issuer->setIssuerDN('CN=Root');
        $issuer->setStartDate('2023-01-01 00:00:00');
        $issuer->setEndDate('2024-12-31 00:00:00');
        $issuer->setExtension('id-ce-basicConstraints', ['cA' => true]);
        $issuer->setExtension('id-ce-keyUsage', ['keyCertSign']);
        $rootKey->sign($issuer);

        $url = $this->startURLFetchServer('body', X509::load("$issuer")->toString(['binary' => true]));
        $leaf = static function (string $start, string $end) use ($issuerKey, $url): X509 {
            $leaf = new X509(EC::createKey('Ed25519')->getPublicKey());
            $leaf->setSubjectDN('CN=leaf.example');
            $leaf->setIssuerDN('CN=Issuer');
            $leaf->setStartDate($start);
            $leaf->setEndDate($end);
            $leaf->setExtension('id-pe-authorityInfoAccess', [[
                'accessMethod' => 'id-ad-caIssuers',
                'accessLocation' => ['uniformResourceIdentifier' => $url],
            ]]);
            $issuerKey->sign($leaf);
            return X509::load("$leaf");
        };
        $old = $leaf('2024-01-01 00:00:00', '2024-12-31 00:00:00');
        $new = $leaf('2026-01-01 00:00:00', '2036-01-01 00:00:00');
        X509::setURLFetchCallback(static fn (): bool => true);

        X509::setTargetValidationDate('2024-06-01');
        $this->assertTrue($old->validateSignature());
        $this->assertCount(1, X509::getCAs());

        // url_fetch_server.php only answers one request so this works only if the issuer was kept
        $this->stopURLFetchServer();
        $this->assertTrue(X509::load("$old")->validateSignature());

        X509::setTargetValidationDate('now');
        $this->assertFalse($new->validateSignature());
        // the issuer that was downloaded earlier has expired and the server is gone so it can't be downloaded again
        $this->assertValidationError($new, ValidationErrorReason::Expired, 1);
    }

    public function testCanonicalDNLeavesCertUnchanged(): void
    {
        // DN_CANON normalizes the values of each RDN. that has to be done on a copy, otherwise the
        // cert's own DN gets lowercased (and mixed up between RDNs) and its signature no longer verifies
        $key = EC::createKey('Ed25519');
        $cert = new X509($key->getPublicKey());
        $cert->setDN('O=Tenant A, CN=Tenant CA');
        $key->sign($cert);
        $cert = X509::load("$cert");

        $dn = $cert->getSubjectDN(X509::DN_STRING);
        $canon = $cert->getSubjectDN(X509::DN_CANON);
        $this->assertSame($dn, $cert->getSubjectDN(X509::DN_STRING));
        $this->assertSame($dn, $cert->getIssuerDN(X509::DN_STRING));
        $this->assertSame($canon, $cert->getSubjectDN(X509::DN_CANON));
        $this->assertTrue($cert->validateSignature(false));
    }

    public function testLooseDNComparisonWithSignature(): void
    {
        // isIssuerOf() compares the canonical DNs with loose DN comparison, which used to change the
        // certs it compared, so the signature check after it failed
        [$caKey, $ca] = $this->createNameConstraintsCA(null);
        X509::addCA($ca);
        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc', [['dNSName' => 'svc.example']]);

        X509::looseDNComparison();
        $this->assertTrue($leaf->validateSignature());
        X509::strictDNComparison();
        $this->assertTrue($leaf->validateSignature());
    }

    public function testNameConstraintsDNSName(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA([
            'permittedSubtrees' => [['base' => ['dNSName' => 'allowed.example']]],
            'excludedSubtrees' => [['base' => ['dNSName' => 'admin.allowed.example']]],
        ]);
        X509::addCA($ca);
        $validate = fn (string $name): bool => $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc', [['dNSName' => $name]])->validateSignature();

        $this->assertTrue($validate('allowed.example'));
        $this->assertTrue($validate('svc.allowed.example'));
        $this->assertTrue($validate('SVC.Allowed.Example'));
        $this->assertFalse($validate('svc.forbidden.example'));
        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc', [['dNSName' => 'svc.forbidden.example']]);
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::NameConstraintViolation, 0, 'dNSName svc.forbidden.example');
        $this->assertFalse($validate('notallowed.example'));
        $this->assertFalse($validate('admin.allowed.example'));
        $this->assertFalse($validate('x.admin.allowed.example'));

        // validateURL() would accept *.allowed.example for https://admin.allowed.example/
        $this->assertFalse($validate('*.allowed.example'));
        $this->assertFalse($validate('*.ALLOWED.EXAMPLE.'));
        $this->assertFalse($validate('*.admin.allowed.example'));
        $this->assertTrue($validate('*.svc.allowed.example'));

        // the same goes for the common name, which validateURL() falls back to when there's no subjectAltName
        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=*.allowed.example');
        $this->assertFalse($leaf->validateSignature());
        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=*.svc.allowed.example');
        $this->assertTrue($leaf->validateSignature());
    }

    public function testNameConstraintsRFC822Name(): void
    {
        // allowed.example is the host itself; .allowed.example would be the hosts in the domain
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [['base' => ['rfc822Name' => 'allowed.example']]]]);
        X509::addCA($ca);
        $validate = fn (string $email): bool => $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=Mail User', [['rfc822Name' => $email]])->validateSignature();

        $this->assertTrue($validate('user@allowed.example'));
        $this->assertTrue($validate('USER@ALLOWED.EXAMPLE'));
        $this->assertTrue($validate('"a@evil.example"@allowed.example'));
        $this->assertFalse($validate('user@sub.allowed.example'));
        $this->assertFalse($validate('user@evil.example'));
        // not a valid mailbox: a parser splitting on the last @ would say allowed.example and one
        // splitting on the first @ would say evil.example, so it's rejected outright
        $this->assertFalse($validate('a@evil.example@allowed.example'));
        $this->assertFalse($validate('Name <user@allowed.example>'));
    }

    public function testNameConstraintsEmailAddressInDN(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [['base' => ['rfc822Name' => 'allowed.example']]]]);
        X509::addCA($ca);

        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=Mail User, emailAddress=user@allowed.example');
        $this->assertTrue($leaf->validateSignature());
        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=Mail User, emailAddress=user@evil.example');
        $this->assertFalse($leaf->validateSignature());
    }

    public function testNameConstraintsDirectoryName(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [['base' => ['directoryName' => [
            'rdnSequence' => [[['type' => 'id-at-organizationName', 'value' => new UTF8String('Tenant A')]]],
        ]]]]]);
        X509::addCA($ca);

        $this->assertTrue($this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc')->validateSignature());
        // the comparison is done on the canonical form of the DN
        $this->assertTrue($this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=tenant  a, CN=svc')->validateSignature());
        $this->assertFalse($this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant B, CN=svc')->validateSignature());
        $this->assertFalse($this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'CN=svc, O=Tenant A')->validateSignature());
    }

    public function testNameConstraintsIPAddress(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [
            ['base' => ['iPAddress' => ['10.0.0.0', '255.0.0.0']]],
            ['base' => ['iPAddress' => ['2001:db8::', 'ffff:ffff::']]],
        ]]);
        X509::addCA($ca);
        $validate = fn (string $ip): bool => $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc', [['iPAddress' => $ip]])->validateSignature();

        $this->assertTrue($validate('10.1.2.3'));
        $this->assertFalse($validate('192.168.1.1'));
        $this->assertTrue($validate('2001:db8::5'));
        $this->assertFalse($validate('2001:dead::1'));
    }

    public function testNameConstraintsCommonName(): void
    {
        // validateURL() falls back to the CN when there's no subjectAltName, so a CN that could be a
        // host name, wildcards and all, is checked against dNSName constraints
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [['base' => ['dNSName' => 'allowed.example']]]]);
        X509::addCA($ca);
        $validate = fn (string $cn): bool => $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', "O=Tenant A, CN=$cn")->validateSignature();

        $this->assertTrue($validate('svc.allowed.example'));
        $this->assertFalse($validate('www.bank.example'));
        $this->assertFalse($validate('*.bank.example'));
        $this->assertFalse($validate('svc_1.bank.example'));
        // a CN that can't be a host name isn't checked
        $this->assertTrue($validate('John Q. Public'));
    }

    public function testNameConstraintsSelfIssuedIntermediate(): void
    {
        // the CA's own DN is outside of its dirName constraint. a self-issued intermediate (eg. after
        // a key rollover) has that same DN and is exempt (RFC 5280 6.1.3 (b)) but any other
        // intermediate isn't
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [
            ['base' => ['dNSName' => 'allowed.example']],
            ['base' => ['directoryName' => ['rdnSequence' => [[['type' => 'id-at-organizationName', 'value' => new UTF8String('Tenant A')]]]]]],
        ]], 'CN=Tenant CA');
        X509::addCA($ca);

        foreach (['CN=Tenant CA' => true, 'CN=Rogue Sub CA' => false] as $dn => $expected) {
            $intKey = EC::createKey('Ed25519');
            $int = new X509($intKey->getPublicKey());
            $int->setSubjectDN($dn);
            $int->setIssuerDN('CN=Tenant CA');
            $int->makeCA();
            // makeCA() points the authority key identifier at the cert's own key
            $int->setExtension('id-ce-authorityKeyIdentifier', ['keyIdentifier' => X509::load($ca)->getExtension('id-ce-subjectKeyIdentifier')['extnValue']]);
            $caKey->sign($int);
            $int = X509::load("$int");

            $url = $this->startURLFetchServer('body', $int->toString(['binary' => true]));
            X509::setURLFetchCallback(static fn (): bool => true);
            // the authority key identifier is what tells the self-issued intermediate apart from the CA
            $keyID = $int->getExtension('id-ce-subjectKeyIdentifier')['extnValue'];
            $this->assertInstanceOf(OctetString::class, $keyID);
            $leaf = $this->createLeaf($intKey, $dn, 'O=Tenant A, CN=svc', [['dNSName' => 'svc.allowed.example']], $url, $keyID);
            $this->assertSame($expected, $leaf->validateSignature());

            $this->stopURLFetchServer();
            X509::clearCAStore();
            X509::addCA($ca);
        }
    }

    public function testNameConstraintsWithSeveralNameTypes(): void
    {
        // reading an iPAddress constraint used to mark the CA as modified, after which it was
        // re-encoded with the dNSName tagged as an IA5String, so the constraints couldn't be read
        // a second time
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [
            ['base' => ['dNSName' => 'allowed.example']],
            ['base' => ['iPAddress' => ['10.0.0.0', '255.0.0.0']]],
        ]]);
        X509::addCA($ca);
        $validate = fn (array $san): bool => $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc', $san)->validateSignature();

        $this->assertTrue($validate([['dNSName' => 'svc.allowed.example']]));
        $this->assertFalse($validate([['dNSName' => 'svc.forbidden.example']]));
        $this->assertTrue($validate([['dNSName' => 'svc2.allowed.example'], ['iPAddress' => '10.1.2.3']]));
        $this->assertFalse($validate([['dNSName' => 'svc2.allowed.example'], ['iPAddress' => '192.168.1.1']]));
    }

    public function testDecodingRulesDontModifyCert(): void
    {
        // an iPAddress name constraint is turned into an address and a mask when it's first read. that's
        // part of decoding it, not a change to the cert, so the cert's original encoding is still used
        [, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [
            ['base' => ['dNSName' => 'allowed.example']],
            ['base' => ['iPAddress' => ['10.0.0.0', '255.0.0.0']]],
        ]]);
        $cert = X509::load($ca);
        $bases = [];
        foreach ($cert->getExtension('id-ce-nameConstraints')['extnValue']['permittedSubtrees'] as $subtree) {
            $bases[] = $subtree['base']->value;
        }
        $this->assertSame(['10.0.0.0', '255.0.0.0'], $bases[1]);
        $this->assertTrue($cert->hasEncoded());
        $this->assertSame(ASN1::extractBER($ca), $cert->toString(['binary' => true]));
    }

    public function testMalformedNameConstraints(): void
    {
        // a critical extension that can't be decoded can't be enforced either
        [$caKey, $ca] = $this->createNameConstraintsCA(new Element("\x04\x03\x01\x01\xff"));
        X509::addCA($ca);
        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc', [['dNSName' => 'svc.allowed.example']]);
        X509::ignoreNameConstraints();
        $this->assertTrue($leaf->validateSignature());
        X509::checkNameConstraints();
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::UndecodableExtension, 1, 'id-ce-nameConstraints');
    }

    public function testUndecodableIPAddressConstraint(): void
    {
        // an address without a mask
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [['base' => ['iPAddress' => new OctetString("\x0a\x00\x00\x01")]]]]);
        X509::addCA($ca);
        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc', [['dNSName' => 'svc.example']]);
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::UndecodableExtension, 1, 'id-ce-nameConstraints');
    }

    public function testUndecodableSubjectAltNameUnderNameConstraints(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [['base' => ['dNSName' => 'allowed.example']]]]);
        X509::addCA($ca);
        $leaf = new X509(EC::createKey('Ed25519')->getPublicKey());
        $leaf->setSubjectDN('O=Tenant A, CN=svc');
        $leaf->setIssuerDN('O=Tenant A, CN=Tenant CA');
        $leaf->setExtension('id-ce-subjectAltName', new Element("\x05\x00"));
        $caKey->sign($leaf);
        $leaf = X509::load("$leaf");
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::UndecodableExtension, 0, 'id-ce-subjectAltName');
    }

    public function testMalformedAuthorityKeyIdentifier(): void
    {
        $key = EC::createKey('Ed25519');
        $cert = new X509($key->getPublicKey());
        $cert->setDN('CN=www.example.com');
        $cert->setSubjectKeyIdentifier("\xaa\xbb");
        $cert->setAuthorityKeyIdentifier("\xaa\xbb\xcc");
        $key->sign($cert);
        // a shorter key identifier followed by a [3], which AuthorityKeyIdentifier doesn't have
        $der = str_replace("\x30\x05\x80\x03\xaa\xbb\xcc", "\x30\x05\x80\x01\xaa\x83\x00", $cert->toString(['binary' => true]));

        // it can't be decoded, like any other extension that can't be
        $cert = X509::load($der);
        $this->assertInstanceOf(Element::class, $cert->getExtension('id-ce-authorityKeyIdentifier')['extnValue']);
        $this->assertSame($der, $cert->toString(['binary' => true]));

        // the certificate isn't self-signed if it's not known what signed it
        $this->assertFalse($cert->validateSignature(false));
        $this->assertValidationError($cert, ValidationErrorReason::IssuerNotFound);
        try {
            X509::load($der)->setDN('CN=www.example.org');
            $this->fail('An exception should have been thrown');
        } catch (BadMethodCallException) {
        }
        $this->assertTrue(X509::isCheckKeyUsageEnabled());
        $this->assertTrue(X509::isCheckBasicConstraintsEnabled());
    }

    public function testNameConstraintsCanBeIgnored(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA(['permittedSubtrees' => [['base' => ['dNSName' => 'allowed.example']]]]);
        X509::addCA($ca);
        $leaf = $this->createLeaf($caKey, 'O=Tenant A, CN=Tenant CA', 'O=Tenant A, CN=svc', [['dNSName' => 'svc.forbidden.example']]);

        $this->assertTrue(X509::isCheckNameConstraintsEnabled());
        $this->assertFalse($leaf->validateSignature());
        X509::ignoreNameConstraints();
        $this->assertFalse(X509::isCheckNameConstraintsEnabled());
        $this->assertTrue($leaf->validateSignature());
        X509::checkNameConstraints();
        $this->assertFalse($leaf->validateSignature());
    }

    public function testReencodedGeneralNamesKeepTheirTags(): void
    {
        // a decoded GeneralName's cached encoding doesn't include the tag of the CHOICE option. when
        // one entry of a subjectAltName changes the rest are re-encoded from that cache and still need
        // their [2], [1], [6] and [4] tags
        $key = EC::createKey('Ed25519');
        $cert = new X509($key->getPublicKey());
        $cert->setDN('CN=svc');
        $cert->setExtension('id-ce-subjectAltName', [
            ['directoryName' => ['rdnSequence' => [[['type' => 'id-at-organizationName', 'value' => new UTF8String('Tenant A')]]]]],
            ['iPAddress' => '10.0.0.1'],
            ['dNSName' => 'svc.example'],
            ['rfc822Name' => 'user@example.com'],
            ['uniformResourceIdentifier' => 'http://svc.example/'],
        ]);
        $key->sign($cert);
        $original = X509::load("$cert")->getExtension('id-ce-subjectAltName')['extnValue']->getEncoded();

        $cert = X509::load("$cert");
        $san = $cert->getExtension('id-ce-subjectAltName')['extnValue'];
        $san[1]['iPAddress'] = '10.0.0.2';
        $reloaded = X509::load("$cert")->getExtension('id-ce-subjectAltName')['extnValue'];
        $this->assertInstanceOf(Constructed::class, $reloaded);

        $this->assertSame(str_replace("\x87\x04\x0a\x00\x00\x01", "\x87\x04\x0a\x00\x00\x02", $original), $reloaded->getEncoded());
        $names = [];
        foreach ($reloaded as $generalName) {
            $names[] = $generalName->index;
        }
        $this->assertSame(['directoryName', 'iPAddress', 'dNSName', 'rfc822Name', 'uniformResourceIdentifier'], $names);
    }

    /**
     * returns the key and the PEM of a CA, with the given name constraints if any
     *
     * @param array<string, list<array{base: array<string, mixed>}>>|Element|null $nameConstraints
     * @return array{EC\PrivateKey, string}
     */
    private function createNameConstraintsCA(array|Element|null $nameConstraints, string $dn = 'O=Tenant A, CN=Tenant CA'): array
    {
        $key = EC::createKey('Ed25519');
        $ca = new X509($key->getPublicKey());
        $ca->setDN($dn);
        $ca->makeCA();
        if (isset($nameConstraints)) {
            $ca->setExtension('id-ce-nameConstraints', $nameConstraints, true);
        }
        $key->sign($ca);
        return [$key, "$ca"];
    }

    /**
     * @param list<array<string, string>>|null $subjectAltName
     */
    private function createLeaf(PrivateKey $issuerKey, string $issuerDN, string $subjectDN, ?array $subjectAltName = null, ?string $caIssuers = null, ?OctetString $authorityKeyID = null): X509
    {
        $leaf = new X509(EC::createKey('Ed25519')->getPublicKey());
        $leaf->setSubjectDN($subjectDN);
        $leaf->setIssuerDN($issuerDN);
        if (isset($subjectAltName)) {
            $leaf->setExtension('id-ce-subjectAltName', $subjectAltName);
        }
        if (isset($caIssuers)) {
            $leaf->setExtension('id-pe-authorityInfoAccess', [[
                'accessMethod' => 'id-ad-caIssuers',
                'accessLocation' => ['uniformResourceIdentifier' => $caIssuers],
            ]]);
        }
        if (isset($authorityKeyID)) {
            $leaf->setExtension('id-ce-authorityKeyIdentifier', ['keyIdentifier' => $authorityKeyID]);
        }
        $issuerKey->sign($leaf);
        return X509::load("$leaf");
    }

    public function testCriticalExtensions(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA(null, 'CN=Root');
        X509::addCA($ca);

        $leaf = static function (string $name, mixed $value, bool $critical) use ($caKey): X509 {
            $leaf = new X509(EC::createKey('Ed25519')->getPublicKey());
            $leaf->setSubjectDN('CN=www.example.com');
            $leaf->setIssuerDN('CN=Root');
            $leaf->setExtension($name, $value, $critical);
            $caKey->sign($leaf);
            return X509::load("$leaf");
        };

        // an extension that phpseclib doesn't know, with a UTF8String in it
        $unknown = new Element("\x0c\x01x");
        $this->assertTrue($leaf('1.3.6.1.4.1.99999.1', $unknown, false)->validateSignature());
        $cert = $leaf('1.3.6.1.4.1.99999.1', $unknown, true);
        $this->assertSame(['1.3.6.1.4.1.99999.1'], $cert->getUnhandledCriticalExtensions());
        $this->assertFalse($cert->validateSignature());
        $this->assertValidationError($cert, ValidationErrorReason::UnhandledCriticalExtension, 0, '1.3.6.1.4.1.99999.1');

        // the application says it checks the extension itself
        X509::addHandledCriticalExtension('1.3.6.1.4.1.99999.1');
        $this->assertSame([], $cert->getUnhandledCriticalExtensions());
        $this->assertTrue($cert->validateSignature());
        X509::removeHandledCriticalExtension('1.3.6.1.4.1.99999.1');
        $this->assertFalse($cert->validateSignature());

        // phpseclib knows certificate policies but doesn't check them
        $policies = [['policyIdentifier' => '2.23.140.1.2.1']];
        $this->assertTrue($leaf('id-ce-certificatePolicies', $policies, false)->validateSignature());
        $this->assertFalse($leaf('id-ce-certificatePolicies', $policies, true)->validateSignature());

        // a critical extension that phpseclib does check is fine, unless it can't be decoded
        $this->assertTrue($leaf('id-ce-keyUsage', ['digitalSignature'], true)->validateSignature());
        $this->assertFalse($leaf('id-ce-subjectAltName', new Element("\x05\x00"), true)->validateSignature());
    }

    public function testDuplicateExtensions(): void
    {
        [$caKey, $ca] = $this->createNameConstraintsCA(null, 'CN=Root');
        X509::addCA($ca);

        $leaf = static function (bool $duplicate) use ($caKey): X509 {
            $leaf = new X509(EC::createKey('Ed25519')->getPublicKey());
            $leaf->setSubjectDN('CN=www.example.com');
            $leaf->setIssuerDN('CN=Root');
            $leaf->setExtension('id-ce-subjectAltName', [['dNSName' => 'www.example.com']]);
            if ($duplicate) {
                $leaf['tbsCertificate']['extensions'][] = [
                    'extnId' => 'id-ce-subjectAltName',
                    'critical' => false,
                    'extnValue' => [['dNSName' => 'www.other.test']],
                ];
            }
            $caKey->sign($leaf);
            return X509::load("$leaf");
        };

        $this->assertTrue($leaf(false)->validateSignature());
        // getExtension() only returns the first one, so the second one would go unchecked
        $cert = $leaf(true);
        $this->assertFalse($cert->validateSignature());
        $this->assertValidationError($cert, ValidationErrorReason::DuplicateExtension, 0, 'id-ce-subjectAltName');
    }

    public function testCriticalExtensionsOfIntermediates(): void
    {
        [$rootKey, $root] = $this->createNameConstraintsCA(null, 'CN=Root');
        X509::addCA($root);

        $intermediateKey = EC::createKey('Ed25519');
        $intermediate = new X509($intermediateKey->getPublicKey());
        $intermediate->setSubjectDN('CN=Intermediate');
        $intermediate->setIssuerDN('CN=Root');
        $intermediate->makeCA();
        $intermediate->setExtension('1.3.6.1.4.1.99999.1', new Element("\x0c\x01x"), true);
        $intermediate->removeExtension('id-ce-authorityKeyIdentifier');
        $rootKey->sign($intermediate);

        // the intermediate isn't in the CA store so it's downloaded
        $url = $this->startURLFetchServer('body', $intermediate->toString(['binary' => true]));
        X509::setURLFetchCallback(static fn (): bool => true);
        $leaf = $this->createLeaf($intermediateKey, 'CN=Intermediate', 'CN=www.example.com', null, $url);
        X509::addHandledCriticalExtension('1.3.6.1.4.1.99999.1');
        $this->assertTrue($leaf->validateSignature());

        // a downloaded issuer is kept, but it's validated again each time it's used
        X509::removeHandledCriticalExtension('1.3.6.1.4.1.99999.1');
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::UnhandledCriticalExtension, 1, '1.3.6.1.4.1.99999.1');
    }

    public function testValidationErrors(): void
    {
        [$rootKey, $root] = $this->createNameConstraintsCA(null, 'CN=Root');

        $leaf = $this->createLeaf($rootKey, 'CN=Root', 'CN=www.example.com');
        $this->assertNull($leaf->getValidationError());
        $this->assertFalse($leaf->validateSignature());
        $error = $leaf->getValidationError();
        $this->assertNotNull($error);
        $this->assertSame(ValidationErrorReason::IssuerNotFound, $error->reason);
        $this->assertSame(0, $error->depth);
        $this->assertSame('Unable to find the issuer', $error->getMessage());

        X509::addCA($root);
        $this->assertTrue($leaf->validateSignature());
        $this->assertNull($leaf->getValidationError());

        // signed by a different key than the CA's
        $forged = $this->createLeaf(EC::createKey('Ed25519'), 'CN=Root', 'CN=www.example.com');
        $this->assertFalse($forged->validateSignature());
        $this->assertValidationError($forged, ValidationErrorReason::InvalidSignature);

        $dated = static function (string $start, string $end) use ($rootKey): X509 {
            $leaf = new X509(EC::createKey('Ed25519')->getPublicKey());
            $leaf->setSubjectDN('CN=www.example.com');
            $leaf->setIssuerDN('CN=Root');
            $leaf->setStartDate($start);
            $leaf->setEndDate($end);
            $rootKey->sign($leaf);
            return X509::load("$leaf");
        };
        X509::setTargetValidationDate('2026-06-01');
        $cert = $dated('2027-01-01 00:00:00', '2028-01-01 00:00:00');
        $this->assertFalse($cert->validateSignature());
        $this->assertValidationError($cert, ValidationErrorReason::NotYetValid);
        $cert = $dated('2024-01-01 00:00:00', '2025-01-01 00:00:00');
        $this->assertFalse($cert->validateSignature());
        $this->assertValidationError($cert, ValidationErrorReason::Expired);
        X509::setTargetValidationDate('now');
    }

    public function testValidationErrorOfSelfSignedCert(): void
    {
        $key = EC::createKey('Ed25519');
        $cert = new X509($key->getPublicKey());
        $cert->setDN('CN=www.example.com');
        $key->sign($cert);
        $cert = X509::load("$cert");

        $this->assertFalse($cert->validateSignature());
        $this->assertValidationError($cert, ValidationErrorReason::SelfSigned);
        $this->assertTrue($cert->validateSignature(false));
        $this->assertNull($cert->getValidationError());

        // the root at the end of a chain of downloaded issuers isn't trusted either
        $root = new X509($key->getPublicKey());
        $root->setDN('CN=Root');
        $root->makeCA();
        $key->sign($root);
        X509::setURLFetchCallback(static fn (): bool => true);
        $url = $this->startURLFetchServer('body', $root->toString(['binary' => true]));
        $leaf = $this->createLeaf($key, 'CN=Root', 'CN=www.example.com', null, $url);
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::SelfSigned, 1);
    }

    public function testValidationErrorOfPathLength(): void
    {
        $rootKey = EC::createKey('Ed25519');
        $root = new X509($rootKey->getPublicKey());
        $root->setDN('CN=Root');
        $root->makeCA();
        $root->setExtension('id-ce-basicConstraints', ['cA' => true, 'pathLenConstraint' => 0], true);
        $rootKey->sign($root);
        X509::addCA("$root");

        $intermediateKey = EC::createKey('Ed25519');
        $intermediate = new X509($intermediateKey->getPublicKey());
        $intermediate->setSubjectDN('CN=Intermediate');
        $intermediate->setIssuerDN('CN=Root');
        $intermediate->makeCA();
        $intermediate->removeExtension('id-ce-authorityKeyIdentifier');
        $rootKey->sign($intermediate);

        // the root's path length constraint of 0 means it can't issue intermediates
        $url = $this->startURLFetchServer('body', $intermediate->toString(['binary' => true]));
        X509::setURLFetchCallback(static fn (): bool => true);
        $leaf = $this->createLeaf($intermediateKey, 'CN=Intermediate', 'CN=www.example.com', null, $url);
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::PathLengthExceeded, 2, '0');
    }

    public function testValidationErrorOfDownloadedIssuer(): void
    {
        [$rootKey, $root] = $this->createNameConstraintsCA(null, 'CN=Root');
        X509::addCA($root);
        X509::setURLFetchCallback(static fn (): bool => true);

        // the intermediate isn't signed by the root
        $intermediateKey = EC::createKey('Ed25519');
        $intermediate = new X509($intermediateKey->getPublicKey());
        $intermediate->setSubjectDN('CN=Intermediate');
        $intermediate->setIssuerDN('CN=Root');
        $intermediate->makeCA();
        $intermediate->removeExtension('id-ce-authorityKeyIdentifier');
        EC::createKey('Ed25519')->sign($intermediate);

        $url = $this->startURLFetchServer('body', $intermediate->toString(['binary' => true]));
        $leaf = $this->createLeaf($intermediateKey, 'CN=Intermediate', 'CN=www.example.com', null, $url);
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::InvalidSignature, 1);

        // the server only answers one request
        $leaf = $this->createLeaf($intermediateKey, 'CN=Intermediate', 'CN=www.example.com', null, $url);
        $this->assertFalse($leaf->validateSignature());
        $this->assertValidationError($leaf, ValidationErrorReason::IssuerNotFound, 0, "$url couldn't be downloaded");
    }

    private function assertValidationError(X509|CRL $subject, ValidationErrorReason $reason, int $depth = 0, ?string $detail = null): void
    {
        $error = $subject->getValidationError();
        $this->assertNotNull($error);
        $this->assertSame($reason, $error->reason, $error->getMessage());
        $this->assertSame($depth, $error->depth, $error->getMessage());
        if (isset($detail)) {
            $this->assertStringContainsString($detail, $error->getMessage());
        }
    }

    public function testURLFetchTimesOut(): void
    {
        // the server keeps sending, so this needs the timeout to cover the whole request
        $url = $this->startURLFetchServer('trickle');
        X509::setURLFetchCallback(static fn (): bool => true);
        X509::setURLFetchTimeout(1);

        $start = microtime(true);
        $this->assertNull(self::callFunc(new X509(), 'fetchURL', [$url]));
        $this->assertLessThan(3, microtime(true) - $start);
    }

    public function testURLFetchConnectTimeoutStaysWithinTimeout(): void
    {
        // 192.0.2.1 is reserved for documentation (RFC 5737), so connecting to it hangs
        X509::setURLFetchCallback(static fn (): bool => true);
        X509::setURLFetchTimeout(1);

        $start = microtime(true);
        $this->assertNull(self::callFunc(new X509(), 'fetchURL', ['http://192.0.2.1/']));
        $took = microtime(true) - $start;
        if ($took < 0.5) {
            $this->markTestSkipped('192.0.2.1 is refused right away on this network, so connecting to it does not hang');
        }
        $this->assertLessThan(3, $took);
    }

    public function testURLFetchTimeoutCoversTheCallback(): void
    {
        // the callback stands in for a slow host name lookup, which comes before connecting too
        $url = $this->startURLFetchServer('keepalive');
        X509::setURLFetchCallback(static function (): bool {
            usleep(300000);
            return true;
        });
        X509::setURLFetchTimeout(0.2);
        $this->assertNull(self::callFunc(new X509(), 'fetchURL', [$url]));
    }

    public function testURLFetchCallbackGetsIPv4ForIPv4MappedAddresses(): void
    {
        // IPv4-mapped IPv6 addresses connect to the IPv4 address in them, which PHP's FILTER_FLAG_NO_PRIV_RANGE
        // and FILTER_FLAG_NO_RES_RANGE don't recognize, so the callback needs to see the IPv4 address
        X509::setURLFetchCallback(function (string $host, string $ip, int $port, string $scheme): bool {
            $this->urlFetches[] = $ip;
            return false;
        });
        $tests = [
            'http://[::ffff:127.0.0.1]/' => '127.0.0.1',
            'http://[::ffff:7f00:1]/' => '127.0.0.1',
            'http://[::FFFF:169.254.169.254]/' => '169.254.169.254',
            'http://[::1]/' => '::1',
            'http://127.0.0.1/' => '127.0.0.1',
        ];
        foreach ($tests as $url => $expected) {
            $this->urlFetches = [];
            $this->assertNull(self::callFunc(new X509(), 'fetchURL', [$url]));
            $this->assertSame([$expected], $this->urlFetches, $url);
        }
    }

    public function testURLFetchMaxSize(): void
    {
        X509::setURLFetchCallback(static fn (): bool => true);
        $this->assertNull(self::callFunc(new X509(), 'fetchURL', [$this->startURLFetchServer('large')]));

        X509::setURLFetchMaxSize(70000);
        $this->assertSame(str_repeat('a', 65536), self::callFunc(new X509(), 'fetchURL', [$this->startURLFetchServer('large')]));
    }

    public function testURLFetchStopsAtAnError(): void
    {
        $url = $this->startURLFetchServer('error');
        X509::setURLFetchCallback(static fn (): bool => true);

        $start = microtime(true);
        $this->assertNull(self::callFunc(new X509(), 'fetchURL', [$url]));
        $this->assertLessThan(3, microtime(true) - $start);
    }

    public function testURLFetchClosesTheConnection(): void
    {
        X509::setURLFetchCallback(static fn (): bool => true);
        X509::setURLFetchTimeout(2);
        $this->assertSame('hello', self::callFunc(new X509(), 'fetchURL', [$this->startURLFetchServer('keepalive')]));
    }

    public function testURLFetchReadsBufferedData(): void
    {
        // the response takes more than one read, and the connection closes a second later. On
        // Windows, PHP 8.3+ said the read that returned the rest of it had timed out
        X509::setURLFetchCallback(static fn (): bool => true);
        X509::setURLFetchTimeout(5);
        $this->assertSame(str_repeat('a', 1481), self::callFunc(new X509(), 'fetchURL', [$this->startURLFetchServer('pause')]));
    }

    public function testURLFetchTimeoutCanBeInfinite(): void
    {
        // each read still waits for the server, rather than spinning until it answers
        if (!function_exists('getrusage')) {
            $this->markTestSkipped('getrusage(), needed to measure the CPU time, is missing');
        }
        $url = $this->startURLFetchServer('late');
        X509::setURLFetchCallback(static fn (): bool => true);
        X509::setURLFetchTimeout(INF);

        $start = $this->getCPUTime();
        $this->assertSame('hello', self::callFunc(new X509(), 'fetchURL', [$url]));
        $this->assertLessThan(0.5, $this->getCPUTime() - $start);
    }

    // the CPU time this process has used, in seconds
    private function getCPUTime(): float
    {
        $usage = getrusage();
        return $usage['ru_utime.tv_sec'] + $usage['ru_stime.tv_sec'] + ($usage['ru_utime.tv_usec'] + $usage['ru_stime.tv_usec']) / 1000000;
    }

    public function testURLFetchSendsThePort(): void
    {
        // the server answers with the Host header, which has to name the URL's port too
        $url = $this->startURLFetchServer('host');
        X509::setURLFetchCallback(static fn (): bool => true);
        $this->assertSame('127.0.0.1:' . parse_url($url, PHP_URL_PORT), self::callFunc(new X509(), 'fetchURL', [$url]));
    }

    public function testIntermediateURLFetchesShareTheTimeout(): void
    {
        $x509 = X509::load($this->getUntrustedAIACert());
        X509::setURLFetchCallback(function (string $host): bool {
            $this->urlFetches[] = $host;
            return false;
        });
        $this->urlFetches = [];

        // the time for the chain is up, so the issuer's issuer isn't fetched
        self::setVar($x509, 'urlFetchDeadline', hrtime(true) / 1e9);
        $this->assertNull(self::callFunc($x509, 'testForIntermediate', [1]));
        $this->assertSame([], $this->urlFetches);

        // a new chain gets the whole timeout
        $this->assertNull(self::callFunc($x509, 'testForIntermediate', [0]));
        $this->assertSame(['127.0.0.1'], $this->urlFetches);
    }

    // issued by an untrusted CA, with an AIA caIssuers URL pointing at a closed local port
    private function getUntrustedAIACert(): string
    {
        return '-----BEGIN CERTIFICATE-----
MIIB8jCCAVugAwIBAgIUHTWE/PzeD+VYYe+kkT/URDbJ2iAwDQYJKoZIhvcNAQEL
BQAwFzEVMBMGA1UEAwwMVW50cnVzdGVkIENBMCAXDTI2MTAzMTE1MjUzNFoYDzk5
OTkxMjMxMjM1OTU5WjAXMRUwEwYDVQQDDAxsZWFmLmV4YW1wbGUwgZ8wDQYJKoZI
hvcNAQEBBQADgY0AMIGJAoGBAJxzhj75AHvADI21Kbb8brwHjiwrnJ3M0ifOV00Y
trCrPGluo9HzCMAZcI2K4BHFKzfvJkiXv5DpeY6bF5SgZ3iQ9qZT+rtUB5yjyfGl
FDg2hI4cIADz2hnNEg5chCEtnh+3akHULc4fRvbsup0RsnNc6ZHFzZsmrUIdaq3b
wa8VAgMBAAGjOTA3MDUGCCsGAQUFBwEBBCkwJzAlBggrBgEFBQcwAoYZaHR0cDov
LzEyNy4wLjAuMToxL2NhLmNydDANBgkqhkiG9w0BAQsFAAOBgQA8yeHCejlZgz3d
ouU2lXbEWrj1E7MQTalzPiu0aCMWp2UFRDqr/bgWc9gu23fHsdhddEHXWhD6VVaS
fq3KdF+5GjQCICaNiff2mRqHRi3rJVuzpOm7CnJ2Jc9mt+p8QRGnVTmHVim5ymeO
p1/+4sG5fGET+m6BqJ+pYKa2/afPfg==
-----END CERTIFICATE-----';
    }

    // runs url_fetch_server.php to answer one request the way $mode says, and returns its URL
    private function startURLFetchServer(string $mode, string $body = ''): string
    {
        $this->stopURLFetchServer();
        $this->server = proc_open([PHP_BINARY, __DIR__ . '/url_fetch_server.php', $mode, base64_encode($body)], [1 => ['pipe', 'w']], $this->serverPipes);
        $port = $this->server ? fgets($this->serverPipes[1]) : false;
        if (!$port) {
            $this->fail('url_fetch_server.php did not start');
        }
        return 'http://127.0.0.1:' . trim($port) . '/';
    }

    private function stopURLFetchServer(): void
    {
        if (is_resource($this->server)) {
            fclose($this->serverPipes[1]);
            proc_terminate($this->server);
            proc_close($this->server);
            $this->server = null;
        }
    }

    public function testValidateDate(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIDITCCAoqgAwIBAgIQT52W2WawmStUwpV8tBV9TTANBgkqhkiG9w0BAQUFADBM
MQswCQYDVQQGEwJaQTElMCMGA1UEChMcVGhhd3RlIENvbnN1bHRpbmcgKFB0eSkg
THRkLjEWMBQGA1UEAxMNVGhhd3RlIFNHQyBDQTAeFw0xMTEwMjYwMDAwMDBaFw0x
MzA5MzAyMzU5NTlaMGgxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlh
MRYwFAYDVQQHFA1Nb3VudGFpbiBWaWV3MRMwEQYDVQQKFApHb29nbGUgSW5jMRcw
FQYDVQQDFA53d3cuZ29vZ2xlLmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkC
gYEA3rcmQ6aZhc04pxUJuc8PycNVjIjujI0oJyRLKl6g2Bb6YRhLz21ggNM1QDJy
wI8S2OVOj7my9tkVXlqGMaO6hqpryNlxjMzNJxMenUJdOPanrO/6YvMYgdQkRn8B
d3zGKokUmbuYOR2oGfs5AER9G5RqeC1prcB6LPrQ2iASmNMCAwEAAaOB5zCB5DAM
BgNVHRMBAf8EAjAAMDYGA1UdHwQvMC0wK6ApoCeGJWh0dHA6Ly9jcmwudGhhd3Rl
LmNvbS9UaGF3dGVTR0NDQS5jcmwwKAYDVR0lBCEwHwYIKwYBBQUHAwEGCCsGAQUF
BwMCBglghkgBhvhCBAEwcgYIKwYBBQUHAQEEZjBkMCIGCCsGAQUFBzABhhZodHRw
Oi8vb2NzcC50aGF3dGUuY29tMD4GCCsGAQUFBzAChjJodHRwOi8vd3d3LnRoYXd0
ZS5jb20vcmVwb3NpdG9yeS9UaGF3dGVfU0dDX0NBLmNydDANBgkqhkiG9w0BAQUF
AAOBgQAhrNWuyjSJWsKrUtKyNGadeqvu5nzVfsJcKLt0AMkQH0IT/GmKHiSgAgDp
ulvKGQSy068Bsn5fFNum21K5mvMSf3yinDtvmX3qUA12IxL/92ZzKbeVCq3Yi7Le
IOkKcGQRCMha8X2e7GmlpdWC1ycenlbN0nbVeSv3JUMcafC4+Q==
-----END CERTIFICATE-----');

        $getValidityPeriodError = new \ReflectionMethod($x509, 'getValidityPeriodError');

        $this->assertSame(ValidationErrorReason::Expired, $getValidityPeriodError->invoke($x509, 'Nov 22, 2018'));
        $this->assertNull($getValidityPeriodError->invoke($x509, 'Nov 22, 2012'));
        $this->assertSame(ValidationErrorReason::NotYetValid, $getValidityPeriodError->invoke($x509, 'Nov 22, 2010'));
    }

    public function testDSALoad(): void
    {
        X509::clearCAStore();
        X509::setTargetValidationDate(null);

        // openssl dsaparam -out params.pem 3072
        // openssl gendsa -out key.pem params.pem
        // openssl req -new -key key.pem -out req.pem
        // openssl x509 -req -in req.pem -signkey key.pem -out certificate.cer

        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIF6jCCBZACCQDH427nRymbrDALBglghkgBZQMEAwIwRTELMAkGA1UEBhMCQVUx
EzARBgNVBAgMClNvbWUtU3RhdGUxITAfBgNVBAoMGEludGVybmV0IFdpZGdpdHMg
UHR5IEx0ZDAeFw0xOTA1MjEwMjE2NTVaFw0xOTA2MjAwMjE2NTVaMEUxCzAJBgNV
BAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBX
aWRnaXRzIFB0eSBMdGQwggTGMIIDOQYHKoZIzjgEATCCAywCggGBAMLpmurU070o
PR1F7HgKror1KV8hL8ipiH9F1PxDp+GOhK8qBVIT355xdt6icQSHwQ3ZPuQzzm42
FKZvLBHtU+UaPwWGOtjjGt7VXGawl1kVudwZ0du7gzvtcScynn09DhsaC3XEiDy6
9CVrPbUck0/TyIzjr0czblRw6znaMoYGW/UlkKF+v86cmx200ASWawuW00QhiRD9
cvoN23TgxZKNachi/2o1TCQ5UIRNUBR6Z50q3cXMIMzmSXl/8TKii655zWdda+au
ecf/GomjJUpaw/7QMzCwgYH18rZdjO2VocUhpbkitayFrjbIaxLmUTLF080GfweX
AUGcMYb6M+9hYey5xEyPLtWcmD0lvFwlOhIHSncKiDsYQLQqRyBRsSQ5wIq2u3Zi
L5f7Jeb/rBF5knt7UhmA/QHYZPUidJFEfgbnm/XTt0I+Ykw9Olkvwx+hwH+552Ox
owIs05XeMwdDUA50HhlLtzLLfU+Hi1LThX/B3Y70i0Z7UjkiS8IBGwIhAN7DyxFC
zsD/nMXC5GKLVjmQATu8wSE0fBtJCTPlCAJdAoIBgCbZ9mTLiVmHwPvzf2Ii5+B4
Acm/OUR0PvOtg7Qp1A0IG3PSyQkbxNySxjxN4kBT/3w2vroLiuRhXc6tenhCWnPv
ZJBbO8XyfI/kcoTxjHC33XWXGuUkCKBHlOupmtdEVcFTkC3LYdEcWgTZ7b8CKaeH
kDvJnmgkkz6OCXO8r5TPAYjh5HCTJkLen5RPKJL9426fNAZJaXz7Zxydisuk7ymY
jTxyPpb1AkV06a/iEFavSzrKi9KSQxvVoSXij18bm9SWzXPZeai6NHd0ZUpwqR0e
Tt784FmpD862YFWcahzbVObY7+JBX9v9H4kTcO7nophKK2BiLDagoqZMSkW8oSOL
4DU0F8K8UkHjtuiLXw40bE9j2uyPqB9UCJ4qygXq0XkTZHuCSfSvGyA16yWobZOV
0szio1/4l6EpmPKYpy1nZ2dk9vEgm4eXxZuhZlmyPTiC6rPGzEHrHkc56SK8Kn8k
sy8Udvsgzr8+UpkN3rBQvgHrEfJnuNTmPGQbLyBukwOCAYUAAoIBgBxS7Ghb6ujq
FFln6AlFL2OrpUrB9q8NZH84o+ygP39Kf/FdJ7CRs4dRL7L0FdruimK6Vsm55rPJ
DSCaDZD45p2deG6mFmdpVAtiDPqOWMm6zGXjU4HhNA70oVOGQ7HkIlRWvbkYPA3z
qT7Ibqe8gFaIkqobCEwQudcoqDlK+5vnO1IYt5zwuy6oeCN9rixaWjRLPm65SKzc
+4l9+XAZWThoKlFL3wVmuZ/3EeYX0G8FAR7nYEFwSTrGQTCAmTMVgYi9TxDLqGMe
M6Nkp2R90dadRBqt6MJ/lZ3jOzgUw4dF9ofIumUJ0Up9sWDPEB96Ng69ZPWbXNo6
799zo1mN2GaxQHfyn6VWjNf649eBg5Q3aNHjOSz9wi9afjs3u44AnBdGdZzlKVXX
obtpt4Nwq9elof+9iwdjKqki6A9h0NWS1w9zjZ21n3Yq69J/XQl0UYYykGSWz65D
bFuYoWPMpfSxEnxDZL5O3nxBCQDlPRxEjKwG/TdKxIJAuhPlgkgknzALBglghkgB
ZQMEAwIDRwAwRAIgJPiEjjf2EMdvVuu5dkxR6OpVdbHST9pWTAUVa0ZMeuYCIBLX
pMAUPdvLhVjjTvw4ypYrNMc4Z3z5n3bfCVzIQL5Z
-----END CERTIFICATE-----');

        $this->assertEquals('id-dsa-with-sha256', $x509['tbsCertificate']['signature']['algorithm']);
        $this->assertInstanceOf(DSA::class, $x509['tbsCertificate']['subjectPublicKeyInfo']);
        $this->assertEquals('id-dsa-with-sha256', $x509['signatureAlgorithm']['algorithm']);

        $this->assertTrue($x509->validateSignature(false));
    }

    public function testECLoad(): void
    {
        X509::clearCAStore();
        X509::setTargetValidationDate(null);

        // openssl req -x509 -nodes -days 3650 -newkey ec:<(openssl ecparam -name prime256v1) -keyout ecdsakey.pem -out ecdsacert.pem

        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIB0zCCAXqgAwIBAgIJAIUvi6ecHYnoMAoGCCqGSM49BAMCMEUxCzAJBgNVBAYT
AkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRn
aXRzIFB0eSBMdGQwHhcNMTkwNTIxMDIxOTMyWhcNMjkwNTE4MDIxOTMyWjBFMQsw
CQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1TdGF0ZTEhMB8GA1UECgwYSW50ZXJu
ZXQgV2lkZ2l0cyBQdHkgTHRkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXYOR
ZYFctekS6LIey8va5CLkQCWZw8JMIRPyWkABB6tjx5xJr8MgYiXB0nS15HC82JYN
fR6NAT6lSnbpcfBgJKNTMFEwHQYDVR0OBBYEFEReRoJtjUXYus7iJWM/T1J7YxVH
MB8GA1UdIwQYMBaAFEReRoJtjUXYus7iJWM/T1J7YxVHMA8GA1UdEwEB/wQFMAMB
Af8wCgYIKoZIzj0EAwIDRwAwRAIgIBo2fgqfVsbKczXodiXamRIv1vmqgo3pIGzV
f11dQP8CIDoB2AbvB3Yk/iGduWpw+3FwNAZ1y/rTqQK6+XgZCt6K
-----END CERTIFICATE-----');

        $this->assertEquals('ecdsa-with-SHA256', $x509['tbsCertificate']['signature']['algorithm']);
        $this->assertInstanceOf(EC::class, $x509['tbsCertificate']['subjectPublicKeyInfo']);
        $this->assertEquals('ecdsa-with-SHA256', $x509['signatureAlgorithm']['algorithm']);

        $this->assertTrue($x509->validateSignature(false));
    }

    public function testPSSLoad(): void
    {
        X509::clearCAStore();
        X509::setTargetValidationDate(null);

        // openssl genpkey -algorithm rsa-pss -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_pubexp:65537 -pkeyopt rsa_pss_keygen_md:sha256 -pkeyopt rsa_pss_keygen_mgf1_md:sha512 -pkeyopt rsa_pss_keygen_saltlen:5 -out CA.priKey
        // openssl req -x509 -new -key CA.priKey -subj "/CN=CA" -sha256 -pkeyopt rsa_pss_keygen_md:sha256 -pkeyopt rsa_pss_keygen_mgf1_md:sha512 -pkeyopt rsa_pss_keygen_saltlen:5 -out CA.cer

        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIDizCCAkOgAwIBAgIUZe4gqXJqqyKvQDBxcbAuPdttxTQwPQYJKoZIhvcNAQEK
MDCgDTALBglghkgBZQMEAgGhGjAYBgkqhkiG9w0BAQgwCwYJYIZIAWUDBAIDogMC
AQUwDTELMAkGA1UEAwwCQ0EwHhcNMTkwNTA5MDI0MTI0WhcNMTkwNjA4MDI0MTI0
WjANMQswCQYDVQQDDAJDQTCCAVIwPQYJKoZIhvcNAQEKMDCgDTALBglghkgBZQME
AgGhGjAYBgkqhkiG9w0BAQgwCwYJYIZIAWUDBAIDogMCAQUDggEPADCCAQoCggEB
AOB5e+yI4nAfiDdhignByF9Hw9BOjCeRk++9m5iSKaZdkzFLPtR3uMw+x+B9xChq
kro/jG1ierEP8YISEDe6wXIRmuSunC1/wqy8oX0xfo23jE7gdSpjk+9cF1cVABPh
ehwcGmzuXeOv/M4iQr41MK8hdqAVJRIA8O7kZuQxpEbLBKsQc9u0eEFrNVf5jYGj
7vsCpW/XmZYaNWQaOK5Psd0rxVaz2CYYG2RiXq2wQiHrFtwOVJAhuHXlOmr4ZjuR
NJLNnHjqkIaRv+JU2VCwPHcbIK4vO7EL7PKVa6g5WY33SzF3aqE7hCk6JeZ4KSSh
i5dq4bRiGpGp1BzrU/t/XTkCAwEAAaNTMFEwHQYDVR0OBBYEFOWZWROhub/avDzR
hDc5biqHzkrYMB8GA1UdIwQYMBaAFOWZWROhub/avDzRhDc5biqHzkrYMA8GA1Ud
EwEB/wQFMAMBAf8wPQYJKoZIhvcNAQEKMDCgDTALBglghkgBZQMEAgGhGjAYBgkq
hkiG9w0BAQgwCwYJYIZIAWUDBAIDogMCAQUDggEBANAoXtrOunHHlrEWNhj8xvwB
pMa3N66PO3wQ/nax73s+xCF57haXjh8mBkDy6DsvctHSyV8RgXQUXaprDLtNA+F3
JIgUNfP4znO98cdQ3tkANvtWA5YuyhyNq9xDzH6LsLB6cZfqPrvFGuvhCmGT9qCk
OKmHrFklewl1sfwIQzK+hHeimaUSrb6SIYYenbvH5XI9vjbA/jojlvIc1mz7Pzmr
9idg8ckxvQ5K3Y01UNBg2vOSaInp+G7N7XlEMERssq6ALMaPm4GrXUlO0cs/mQXd
edu9tyNNr2vvZjshoY5y58+hVIjee/Pzxa7GX0LDEmK8FdFBxWeNx0g/TsZj6GE=
-----END CERTIFICATE-----');

        $this->assertEquals('id-RSASSA-PSS', $x509['tbsCertificate']['signature']['algorithm']);
        $this->assertInstanceOf(RSA::class, $x509['tbsCertificate']['subjectPublicKeyInfo']);
        $this->assertEquals('id-RSASSA-PSS', $x509['signatureAlgorithm']['algorithm']);

        $this->assertTrue($x509->validateSignature(false));
    }

    public function testDSASave(): void
    {
        $private = '-----BEGIN DSA PRIVATE KEY-----
MIIE1QIBAAKCAYEAwuma6tTTvSg9HUXseAquivUpXyEvyKmIf0XU/EOn4Y6EryoF
UhPfnnF23qJxBIfBDdk+5DPObjYUpm8sEe1T5Ro/BYY62OMa3tVcZrCXWRW53BnR
27uDO+1xJzKefT0OGxoLdcSIPLr0JWs9tRyTT9PIjOOvRzNuVHDrOdoyhgZb9SWQ
oX6/zpybHbTQBJZrC5bTRCGJEP1y+g3bdODFko1pyGL/ajVMJDlQhE1QFHpnnSrd
xcwgzOZJeX/xMqKLrnnNZ11r5q55x/8aiaMlSlrD/tAzMLCBgfXytl2M7ZWhxSGl
uSK1rIWuNshrEuZRMsXTzQZ/B5cBQZwxhvoz72Fh7LnETI8u1ZyYPSW8XCU6EgdK
dwqIOxhAtCpHIFGxJDnAira7dmIvl/sl5v+sEXmSe3tSGYD9Adhk9SJ0kUR+Bueb
9dO3Qj5iTD06WS/DH6HAf7nnY7GjAizTld4zB0NQDnQeGUu3Mst9T4eLUtOFf8Hd
jvSLRntSOSJLwgEbAiEA3sPLEULOwP+cxcLkYotWOZABO7zBITR8G0kJM+UIAl0C
ggGAJtn2ZMuJWYfA+/N/YiLn4HgByb85RHQ+862DtCnUDQgbc9LJCRvE3JLGPE3i
QFP/fDa+uguK5GFdzq16eEJac+9kkFs7xfJ8j+RyhPGMcLfddZca5SQIoEeU66ma
10RVwVOQLcth0RxaBNntvwIpp4eQO8meaCSTPo4Jc7yvlM8BiOHkcJMmQt6flE8o
kv3jbp80BklpfPtnHJ2Ky6TvKZiNPHI+lvUCRXTpr+IQVq9LOsqL0pJDG9WhJeKP
Xxub1JbNc9l5qLo0d3RlSnCpHR5O3vzgWakPzrZgVZxqHNtU5tjv4kFf2/0fiRNw
7ueimEorYGIsNqCipkxKRbyhI4vgNTQXwrxSQeO26ItfDjRsT2Pa7I+oH1QInirK
BerReRNke4JJ9K8bIDXrJahtk5XSzOKjX/iXoSmY8pinLWdnZ2T28SCbh5fFm6Fm
WbI9OILqs8bMQeseRznpIrwqfySzLxR2+yDOvz5SmQ3esFC+AesR8me41OY8ZBsv
IG6TAoIBgBxS7Ghb6ujqFFln6AlFL2OrpUrB9q8NZH84o+ygP39Kf/FdJ7CRs4dR
L7L0FdruimK6Vsm55rPJDSCaDZD45p2deG6mFmdpVAtiDPqOWMm6zGXjU4HhNA70
oVOGQ7HkIlRWvbkYPA3zqT7Ibqe8gFaIkqobCEwQudcoqDlK+5vnO1IYt5zwuy6o
eCN9rixaWjRLPm65SKzc+4l9+XAZWThoKlFL3wVmuZ/3EeYX0G8FAR7nYEFwSTrG
QTCAmTMVgYi9TxDLqGMeM6Nkp2R90dadRBqt6MJ/lZ3jOzgUw4dF9ofIumUJ0Up9
sWDPEB96Ng69ZPWbXNo6799zo1mN2GaxQHfyn6VWjNf649eBg5Q3aNHjOSz9wi9a
fjs3u44AnBdGdZzlKVXXobtpt4Nwq9elof+9iwdjKqki6A9h0NWS1w9zjZ21n3Yq
69J/XQl0UYYykGSWz65DbFuYoWPMpfSxEnxDZL5O3nxBCQDlPRxEjKwG/TdKxIJA
uhPlgkgknwIgdDqqKIAF60ouiynsbU53ERS0TwpjeFiYGA48SwYW3Nk=
-----END DSA PRIVATE KEY-----';
        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(DSA\PrivateKey::class, $private);
        $x509 = new X509($private->getPublicKey());
        $x509->addDNProp('id-at-organizationName', 'phpseclib demo cert');
        $private->sign($x509);
        $x509 = "$x509";

        $x509 = X509::load($x509);
        $this->assertEquals('id-dsa-with-sha256', $x509['tbsCertificate']['signature']['algorithm']);
        $this->assertInstanceOf(DSA::class, $x509['tbsCertificate']['subjectPublicKeyInfo']);
        $this->assertEquals('id-dsa-with-sha256', $x509['signatureAlgorithm']['algorithm']);
    }

    public function testECSave(): void
    {
        $private = '-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQ0o1byJQbAcuklBt
MENv2e0W3cE6gRmETxEvTBAxRTShRANCAARdg5FlgVy16RLosh7Ly9rkIuRAJZnD
wkwhE/JaQAEHq2PHnEmvwyBiJcHSdLXkcLzYlg19Ho0BPqVKdulx8GAk
-----END PRIVATE KEY-----';
        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(EC\PrivateKey::class, $private);
        $x509 = new X509($private->getPublicKey());
        $x509->addDNProp('id-at-organizationName', 'phpseclib demo cert');
        $private->sign($x509);
        $x509 = "$x509";

        $x509 = X509::load($x509);
        $this->assertEquals('ecdsa-with-SHA256', $x509['tbsCertificate']['signature']['algorithm']);
        $this->assertInstanceOf(EC::class, $x509['tbsCertificate']['subjectPublicKeyInfo']);
        $this->assertEquals('ecdsa-with-SHA256', $x509['signatureAlgorithm']['algorithm']);
    }

    public function testPSSSave(): void
    {
        $private = '-----BEGIN RSA PRIVATE KEY-----
MIICXAIBAAKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0FPqri0cb2JZfXJ/DgYSF6vUp
wmJG8wVQZKjeGcjDOL5UlsuusFncCzWBQ7RKNUSesmQRMSGkVb1/3j+skZ6UtW+5u09lHNsj6tQ5
1s1SPrCBkedbNf0Tp0GbMJDyR4e9T04ZZwIDAQABAoGAFijko56+qGyN8M0RVyaRAXz++xTqHBLh
3tx4VgMtrQ+WEgCjhoTwo23KMBAuJGSYnRmoBZM3lMfTKevIkAidPExvYCdm5dYq3XToLkkLv5L2
pIIVOFMDG+KESnAFV7l2c+cnzRMW0+b6f8mR1CJzZuxVLL6Q02fvLi55/mbSYxECQQDeAw6fiIQX
GukBI4eMZZt4nscy2o12KyYner3VpoeE+Np2q+Z3pvAMd/aNzQ/W9WaI+NRfcxUJrmfPwIGm63il
AkEAxCL5HQb2bQr4ByorcMWm/hEP2MZzROV73yF41hPsRC9m66KrheO9HPTJuo3/9s5p+sqGxOlF
L0NDt4SkosjgGwJAFklyR1uZ/wPJjj611cdBcztlPdqoxssQGnh85BzCj/u3WqBpE2vjvyyvyI5k
X6zk7S0ljKtt2jny2+00VsBerQJBAJGC1Mg5Oydo5NwD6BiROrPxGo2bpTbu/fhrT8ebHkTz2epl
U9VQQSQzY1oZMVX8i1m5WUTLPz2yLJIBQVdXqhMCQBGoiuSoSjafUhV7i1cEGpb88h5NBYZzWXGZ
37sJ5QsW+sJyoNde3xH8vdXhzU7eT82D6X/scw9RZz+/6rCJ4p0=
-----END RSA PRIVATE KEY-----';
        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(RSA\PrivateKey::class, $private);
        $x509 = new X509($private->getPublicKey());
        $x509->addDNProp('id-at-organizationName', 'phpseclib demo cert');
        $private->sign($x509);
        $x509 = "$x509";

        $x509 = X509::load($x509)->toArray();
        $this->assertEquals('id-RSASSA-PSS', $x509['tbsCertificate']['signature']['algorithm']);
        $this->assertArrayHasKey('parameters', $x509['tbsCertificate']['signature']);
        $this->assertInstanceOf(RSA::class, $x509['tbsCertificate']['subjectPublicKeyInfo']);
        $this->assertEquals('id-RSASSA-PSS', $x509['signatureAlgorithm']['algorithm']);
        $this->assertArrayHasKey('parameters', $x509['signatureAlgorithm']);
    }

    public function testPKCS1Save(): void
    {
        $private = '-----BEGIN RSA PRIVATE KEY-----
MIICXAIBAAKBgQCqGKukO1De7zhZj6+H0qtjTkVxwTCpvKe4eCZ0FPqri0cb2JZfXJ/DgYSF6vUp
wmJG8wVQZKjeGcjDOL5UlsuusFncCzWBQ7RKNUSesmQRMSGkVb1/3j+skZ6UtW+5u09lHNsj6tQ5
1s1SPrCBkedbNf0Tp0GbMJDyR4e9T04ZZwIDAQABAoGAFijko56+qGyN8M0RVyaRAXz++xTqHBLh
3tx4VgMtrQ+WEgCjhoTwo23KMBAuJGSYnRmoBZM3lMfTKevIkAidPExvYCdm5dYq3XToLkkLv5L2
pIIVOFMDG+KESnAFV7l2c+cnzRMW0+b6f8mR1CJzZuxVLL6Q02fvLi55/mbSYxECQQDeAw6fiIQX
GukBI4eMZZt4nscy2o12KyYner3VpoeE+Np2q+Z3pvAMd/aNzQ/W9WaI+NRfcxUJrmfPwIGm63il
AkEAxCL5HQb2bQr4ByorcMWm/hEP2MZzROV73yF41hPsRC9m66KrheO9HPTJuo3/9s5p+sqGxOlF
L0NDt4SkosjgGwJAFklyR1uZ/wPJjj611cdBcztlPdqoxssQGnh85BzCj/u3WqBpE2vjvyyvyI5k
X6zk7S0ljKtt2jny2+00VsBerQJBAJGC1Mg5Oydo5NwD6BiROrPxGo2bpTbu/fhrT8ebHkTz2epl
U9VQQSQzY1oZMVX8i1m5WUTLPz2yLJIBQVdXqhMCQBGoiuSoSjafUhV7i1cEGpb88h5NBYZzWXGZ
37sJ5QsW+sJyoNde3xH8vdXhzU7eT82D6X/scw9RZz+/6rCJ4p0=
-----END RSA PRIVATE KEY-----';
        $private = PublicKeyLoader::load($private);
        $this->assertInstanceOf(RSA\PrivateKey::class, $private);
        $private = $private
            ->withPadding(RSA::SIGNATURE_PKCS1)
            ->withHash('sha256');
        $x509 = new X509($private->getPublicKey());
        $x509->addDNProp('id-at-organizationName', 'phpseclib demo cert');
        $private->sign($x509);
        $x509 = "$x509";

        $x509 = X509::load($x509)->toArray();
        $this->assertEquals('sha256WithRSAEncryption', $x509['tbsCertificate']['signature']['algorithm']);
        $this->assertInstanceOf(RSA::class, $x509['tbsCertificate']['subjectPublicKeyInfo']);
        $this->assertEquals('sha256WithRSAEncryption', $x509['signatureAlgorithm']['algorithm']);
    }

    public function testLongTagOnBadCert(): void
    {
        // the problem with this cert is that it'd cause an infinite loop
        $cert = '-----BEGIN CERTIFICATE-----
MIIBjDCCATGgAwIBAgIJAJSiNCIEEiyyMAoGCCqGSM49BAMCMA0xCzAJBgNVBAMM
AkNBMB4XDTE5MDUwOTAzMTUzMFoXDTE5MDYwODAzMTUzMFowDTELMAkGA1UEAwwC
Q0FNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUU4K0R0TDM0Syt0
RzZGR3o2QXJ2QzlySnlmN1Y5N09wY3ZWeG1IbjRXQStXc0E2L0dxLzZ1cUFBdG5Y
RDZOQUxsRVVSVFZCcmlvNjB4L0xZN1ZoTmx0UT09o1kwVzAgBgNVHQ4BAf8EFgQU
25GbjmtucxjEGkWrB2R6AB6/yrkwIgYDVR0jAQH/BBgwFoAU25GbjmtucxjEGkWr
B2R6AB6/yrkwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEA6ZB6
+KlUM1ZXFrxtDxLWqp51myWDulWjnK6cl7b5AVgCIQCRdthTn8JlN5bRSnJ6qiCk
A9bhRA0cVk7bAEU2c44CYg==
-----END CERTIFICATE-----';
        $this->expectException(UnexpectedValueException::class);
        X509::load($cert)->toArray();
    }

    public function testLongTagOnBadCert2(): void
    {
        // the problem with this cert is that it'd cause an infinite loop
        $cert = '-----BEGIN CERTIFICATE-----
MIIBjDCCATGgAwIBAgIJAJSiNCIEEiyyMAoGCCqGSM49BAMCMA0xCzAJBgNVBAMM
AkNBMB4XDTE5MDUwOTAzMTUzMFoXDTE5MDYwODAzMTUzMFowDTELMAkGA1UEAwwC
Q0FNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUU4K0R0TDM0Syt0
RzZGR3o2QXJ2QzlySnlmN1Y5N09wY3ZWeG1IbjRXQStXc0E2L0dxLzZ1cUFBdG5Y
RDZOQUxsRVVSVFZCcmlvNjB4L0xZN1ZoTmx0UT09o1kwVzAgBgNVHQ4BAf8EFgQU
25GbjmtucxjEGkWrB2R6AB6/yrkwIgYDVR0jAQH/BBgwFoAU25GbjmtucxjEGkWr
B2R6AB6/yrkwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEA6ZB6
+KlUM1ZXFrxtDxLWqp51myWDulWjnK6cl7b5AVgCIQCRdthTn8JlN5bRSnJ6qiCk
A9bhRA0cVk7bAEU2c44CYg==
-----END CERTIFICATE-----';

        ASN1::enableBlobsOnBadDecodes();

        $x509 = X509::load($cert);
        $this->assertInstanceOf(MalformedData::class, $x509['tbsCertificate']['subjectPublicKeyInfo']);

        ASN1::disableBlobsOnBadDecodes();
    }

    // from CVE-2024-27355
    public function testLongOID(): void
    {
        $cert = file_get_contents(__DIR__ . '/mal-cert-02.der');

        $x509 = X509::load($cert);
        $this->expectException(ResourceLimitException::class);
        $x509->toArray();
    }

    // from CVE-2024-27355
    public function testLongOID2(): void
    {
        $cert = file_get_contents(__DIR__ . '/mal-cert-02.der');

        ASN1::enableBlobsOnBadDecodes();

        $x509 = X509::load($cert);
        $this->assertInstanceOf(MalformedData::class, $x509['signatureAlgorithm']['algorithm']);

        ASN1::disableBlobsOnBadDecodes();
    }

    #[Group('github1387')]
    public function testNameConstraintIP(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIGcDCCBVigAwIBAgIQRUgJC4ec7yFWcqzT3mwbWzANBgkqhkiG9w0BAQwFADB1MQswCQYDVQQG
EwJFRTEiMCAGA1UECgwZQVMgU2VydGlmaXRzZWVyaW1pc2tlc2t1czEoMCYGA1UEAwwfRUUgQ2Vy
dGlmaWNhdGlvbiBDZW50cmUgUm9vdCBDQTEYMBYGCSqGSIb3DQEJARYJcGtpQHNrLmVlMCAXDTE1
MTIxNzEyMzg0M1oYDzIwMzAxMjE3MjM1OTU5WjBjMQswCQYDVQQGEwJFRTEiMCAGA1UECgwZQVMg
U2VydGlmaXRzZWVyaW1pc2tlc2t1czEXMBUGA1UEYQwOTlRSRUUtMTA3NDcwMTMxFzAVBgNVBAMM
DkVTVEVJRC1TSyAyMDE1MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA0oH61NDxbdW9
k8nLA1qGaL4B7vydod2Ewp/STBZB3wEtIJCLdkpEsS8pXfFiRqwDVsgGGbu+Q99trlb5LI7yi7rI
kRov5NftBdSNPSU5rAhYPQhvZZQgOwRaHa5Ey+BaLJHmLqYQS9hQvQsCYyws+xVvNFUpK0pGD64i
ycqdMuBl/nWq3fLuZppwBh0VFltm4nhr/1S0R9TRJpqFUGbGr4OK/DwebQ5PjhdS40gCUNwmC7fP
Q4vIH+x+TCk2aG+u3MoAz0IrpVWqiwzG/vxreuPPAkgXeFCeYf6fXLsGz4WivsZFbph2pMjELu6s
ltlBXfAG3fGv43t91VXicyzR/eT5dsB+zFsW1sHV+1ONPr+qzgDxCH2cmuqoZNfIIq+buob3eA8e
e+XpJKJQr+1qGrmhggjvAhc7m6cU4x/QfxwRYhIVNhJf+sKVThkQhbJ9XxuKk3c18wymwL1mpDD0
PIGJqlssMeiuJ4IzagFbgESGNDUd4icm0hQT8CmQeUm1GbWeBYseqPhMQX97QFBLXJLVy2SCyoAz
7Bq1qA43++EcibN+yBc1nQs2Zoq8ck9MK0bCxDMeUkQUz6VeQGp69ImOQrsw46qTz0mtdQrMSbnk
XCuLan5dPm284J9HmaqiYi6j6KLcZ2NkUnDQFesBVlMEm+fHa2iR6lnAFYZ06UECAwEAAaOCAgow
ggIGMB8GA1UdIwQYMBaAFBLyWj7qVhy/zQas8fElyalL1BSZMB0GA1UdDgQWBBSzq4i8mdVipIUq
CM20HXI7g3JHUTAOBgNVHQ8BAf8EBAMCAQYwdwYDVR0gBHAwbjAIBgYEAI96AQIwCQYHBACL7EAB
AjAwBgkrBgEEAc4fAQEwIzAhBggrBgEFBQcCARYVaHR0cHM6Ly93d3cuc2suZWUvQ1BTMAsGCSsG
AQQBzh8BAjALBgkrBgEEAc4fAQMwCwYJKwYBBAHOHwEEMBIGA1UdEwEB/wQIMAYBAf8CAQAwQQYD
VR0eBDowOKE2MASCAiIiMAqHCAAAAAAAAAAAMCKHIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAMCcGA1UdJQQgMB4GCCsGAQUFBwMJBggrBgEFBQcDAgYIKwYBBQUHAwQwfAYIKwYBBQUH
AQEEcDBuMCAGCCsGAQUFBzABhhRodHRwOi8vb2NzcC5zay5lZS9DQTBKBggrBgEFBQcwAoY+aHR0
cDovL3d3dy5zay5lZS9jZXJ0cy9FRV9DZXJ0aWZpY2F0aW9uX0NlbnRyZV9Sb290X0NBLmRlci5j
cnQwPQYDVR0fBDYwNDAyoDCgLoYsaHR0cDovL3d3dy5zay5lZS9yZXBvc2l0b3J5L2NybHMvZWVj
Y3JjYS5jcmwwDQYJKoZIhvcNAQEMBQADggEBAHRWDGI3P00r2sOnlvLHKk9eE7X93eT+4e5TeaQs
OpE5zQRUTtshxN8Bnx2ToQ9rgi18q+MwXm2f0mrGakYYG0bix7ZgDQvCMD/kuRYmwLGdfsTXwh8K
uL6uSHF+U/ZTss6qG7mxCHG9YvebkN5Yj/rYRvZ9/uJ9rieByxw4wo7b19p22PXkAkXP5y3+qK/O
et98lqwI97kJhiS2zxFYRk+dXbazmoVHnozYKmsZaSUvoYNNH19tpS7BLdsgi9KpbvQLb5ywIMq9
ut3+b2Xvzq8yzmHMFtLIJ6Afu1jJpqD82BUAFcvi5vhnP8M7b974R18WCOpgNQvXDI+2/8ZINeU=
-----END CERTIFICATE-----');
        $x509 = X509::load("$x509");
        $this->assertSame(['0.0.0.0', '0.0.0.0'], $x509['tbsCertificate']['extensions'][5]['extnValue']['excludedSubtrees'][1]['base']['iPAddress']);
        $this->assertSame(['0.0.0.0', '0.0.0.0'], $x509->getExtension('id-ce-nameConstraints')['extnValue']['excludedSubtrees'][1]['base']['iPAddress']);
    }

    #[Group('github1456')]
    public function testRandomString(): void
    {
        $a = 'da7e705569d4196cd49cf3b3d92cd435ca34ccbe';
        $a = pack('H*', $a);

        $this->expectException(UnexpectedValueException::class);
        X509::load($a)->toArray();
    }

    #[Group('github1542')]
    public function testMultiCertPEM(): void
    {
        $a = '-----BEGIN CERTIFICATE-----
MIILODCCCSCgAwIBAgIQDh0LGipJ++wxFLj8X5MXKDANBgkqhkiG9w0BAQsFADCB
kDELMAkGA1UEBhMCVVMxDTALBgNVBAgTBFV0YWgxDTALBgNVBAcTBExlaGkxFzAV
BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29t
MS8wLQYDVQQDEyZEaWdpQ2VydCBWZXJpZmllZCBNYXJrIEludGVybWVkaWF0ZSBD
QTAeFw0yMDA3MzAwMDAwMDBaFw0yMTAxMjUxMjAwMDBaMIIBDjEdMBsGA1UEDxMU
UHJpdmF0ZSBPcmdhbml6YXRpb24xEzARBgsrBgEEAYI3PAIBAxMCVVMxGTAXBgsr
BgEEAYI3PAIBAhMIRGVsYXdhcmUxEDAOBgNVBAUTBzM2MzMwMTkxGTAXBgNVBAkT
EDEwMDAgVyBNYXVkZSBBdmUxDjAMBgNVBBETBTk0MDg1MQswCQYDVQQGEwJVUzET
MBEGA1UECBMKQ2FsaWZvcm5pYTESMBAGA1UEBxMJU3Vubnl2YWxlMR0wGwYDVQQK
ExRMaW5rZWRJbiBDb3Jwb3JhdGlvbjESMBAGCisGAQQBg55fAQMTAlVTMRcwFQYK
KwYBBAGDnl8BBBMHNTY3NTczOTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoC
ggEBAOCl7WccAcvSaf5+pNsV82VjFuwdzEwjDYESZmIuurz95e+JtJZst/M3Hw90
YxKSDV4LdaVFAogXy2F+Npit1KhbBEb8vbBkm4LJ3iM8teE/10JugLyxrcVi3LSj
iKHs+rqxcTJsVYoR+CuPLuAbu4xKi+xQ4tVafrFd0Y21n6OL8nB2SRISHF58kRXq
UDW/NippF1AhcdCc5L5EmXFPCpyWfv+UXgTj9i+/I9AWUC3diHckb5NXd/wS7Jmq
5FE0uixRGTixI5a9uZr0jasTtfhlVtvqFyDmzARB/q9IU0eXm3dtcCJISIXGum6o
yCFUk8pyYsGd/M5Fyw7zbmEqsucCAwEAAaOCBgswggYHMB8GA1UdIwQYMBaAFOsN
zmX0UnV7TbPUsz0w41AYq+NuMB0GA1UdDgQWBBSkuL0+t0wu/+y2xkUY/FOSsiuV
ODAXBgNVHREEEDAOggxsaW5rZWRpbi5jb20wEwYDVR0lBAwwCgYIKwYBBQUHAx8w
gZkGA1UdHwSBkTCBjjBFoEOgQYY/aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0Rp
Z2lDZXJ0VmVyaWZpZWRNYXJrSW50ZXJtZWRpYXRlQ0EuY3JsMEWgQ6BBhj9odHRw
Oi8vY3JsNC5kaWdpY2VydC5jb20vRGlnaUNlcnRWZXJpZmllZE1hcmtJbnRlcm1l
ZGlhdGVDQS5jcmwwUAYDVR0gBEkwRzA3BglghkgBhv1sCgEwKjAoBggrBgEFBQcC
ARYcaHR0cHM6Ly93d3cuZGlnaWNlcnQuY29tL0NQUzAMBgorBgEEAYOeXwEBMF4G
CCsGAQUFBwEBBFIwUDBOBggrBgEFBQcwAoZCaHR0cDovL2NhY2VydHMuZGlnaWNl
cnQuY29tL0RpZ2lDZXJ0VmVyaWZpZWRNYXJrSW50ZXJtZWRpYXRlQ0EuY3J0MAwG
A1UdEwEB/wQCMAAwggOsBggrBgEFBQcBDASCA54wggOaooIDlqCCA5IwggOOMIID
ijCCA4YWDWltYWdlL3N2Zyt4bWwwIzAhMAkGBSsOAwIaBQAEFGckN8uhuoNkcXXh
wRAm7wkz4JRLMIIDThaCA0pkYXRhOmltYWdlL3N2Zyt4bWw7YmFzZTY0LEg0c0lB
QUFBQUFBQUNsMVR5MjdiTUJDODl5c0k5VXlhKytLanNITElJVWlCRnVqSjkxUlJR
cUdLSGNTQ25PYnJ1NVRVQkMwTVNKN2w3SEozZHJRL3o0OW03bC9PdytuWU51Q3dN
YTlQNC9IY05tV2Fuci9zZHBmTHhWM0luVjRlZCtpOTN5bS9NWmZoZmlwdEUySm9U
T21IeHpKdFlCNzZ5L1hwdFcyODhVWWpab24rdkR2M1AxNU9EOFBZdDgwMEhIL2I1
M056dForR2FleXZ2ZzNIWC8zOTErTit0K0w5ODkxVWpITEh0dm5zWTB6WFd1Ryti
YjVMQkJkek5vR2NSTHdGenk1NzdpeWk4eHlzUXdETDNnR2dnZWlZWTBYczJWQjJu
T0ZRODFQb0hBcVltaFBGUUhLRXVSTDBIdk5CbHhBTGgrQlNsazZwb0R3VXJnUU1i
R3QxcVVBazJwVjlBRS9PQitxc0k1S2xwUlN0cG5GSWxSSlo3RWVDZHZQVzdQNmQ5
T2JtWmgwVFdGd01ZakJrNXlHVnBFc0pNbU1BUjVHS1hmRmhPMzU3cWwwbnNFRGVl
Y29kQmcyVFZVblFjSFJBYkJBMHRDTGRpTDQ4OHRrdVVkZzRkbzF1SExzRlY0cjlD
Q3BsMXRJeDZKemVnMFZ4T2RGeUFTODhMMm03WU1sNnl1QkN5bVpycnNUb2N1YVpS
S094YUZhUXV5UTZGNXJ0cGI3UnUxd1N0SXdPcVV2NkZORjRWdFVqR1dGdEp2NUZn
S3p5d3d4TWprUnVXZFFBZEdEZEJqSjIzdXJGVEdvT0liU3FHRUZhNjc0RGJUQkg0
eTBuOVFBWjBqWHE2WVpDckhZNmlGYlI3cXYwa04rVi8zK0RIdXB2WFdLQXJNcWdF
YThWTXBXbytXRkdVcURPVWkxVXh3M3BJR20yUzZ4VXgyU0FlVUc2V2xGVDUvVnN0
S3FkVitlcWtwNHFTTHFnQlJTcmpnRzFTTlRCb0pETE10ZWpHTWEwT0hyNVg3Q3VZ
cXlPaC9WMFhwNjNJWUxTMTl4YUtlZGx0UHFsWDMzNkEwYlJhNW9nQkFBQTCBigYK
KwYBBAHWeQIEAgR8BHoAeAB2AFVZU64wlgCAbNLrUgimyZ6TGCisEFa0QhxVNhVM
X3WsAAABc6DTF3wAAAQDAEcwRQIgRsnN1miYsyCMT234C14MaMgSAgKHXmc7RrBM
a/1ovTMCIQCOc/THDvltzhZrtnoRSbjc2EYp57A0VVHvduQPa7FKBDANBgkqhkiG
9w0BAQsFAAOCAgEA8UQt5jcUeOaDkhvbLq380Oq1Jy8Vr1BO1GPisn20KRCz/NvE
56f8hhmZlZ1xXfOM+JCaGQnwVwcRBQtLQ/+6bmeT8/WM3hf9A5rP0g0ZxvaAlQtu
e6UjvgnNx02QOKNPrmxN0rW8s24kUi0OAf1ump3SY5Ab+S+ywRG7Ah+3qch+FwA8
CYau9TgV5kvfYDRULBM84EeFhsPcwT+YJ5u7RvkGQobqNao21Ti5tupiks/9NzI8
splBS77Z6bPdFGvZ7pJdXiiDB2+SZdyv8iqDFM6mKRbOcuwAHcTY2zVhcS46H7SO
8OU7L/2y0XQB1rMtQDarCKwdAcsAb2e+N8mYQ0glQX4k41Sf4saMXsU1EjnOCUas
YxvVgJRD+fe4JWf8EO59fElzkrQsT3guBIzV5Kg1dYaCHngCYQIakjKQM0eKxZ3d
vn4648A0vXynhJUThOSxN4jbvVA5uYYHqHDMjJtkBPDA7HtLSIxRNattshOAoeC5
LMszAsL9th/WoXkAa2lTs2kashOHEpx+ncGactrL8tu7dvU01Yk6yP1QAjFEo1Nt
8umUG7jQQIuquB2ry4qzFuQvKpbNQZ//9RsSmq1nni+DEKd/S63N7T8M0FpioLVm
Z2OXFTCG5ORjPUOyMGjxzjEPZWmTOG+gqNOc0HKXbuBAsGZbK4dind+YdZE=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIHLzCCBRegAwIBAgIQDZXVhKBTvJ0ZjW6meNxHhTANBgkqhkiG9w0BAQsFADCB
iDELMAkGA1UEBhMCVVMxDTALBgNVBAgTBFV0YWgxDTALBgNVBAcTBExlaGkxFzAV
BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29t
MScwJQYDVQQDEx5EaWdpQ2VydCBWZXJpZmllZCBNYXJrIFJvb3QgQ0EwHhcNMTkw
OTIzMTIyNTQyWhcNMzQwOTIzMTIyNTQyWjCBkDELMAkGA1UEBhMCVVMxDTALBgNV
BAgTBFV0YWgxDTALBgNVBAcTBExlaGkxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMu
MRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMS8wLQYDVQQDEyZEaWdpQ2VydCBW
ZXJpZmllZCBNYXJrIEludGVybWVkaWF0ZSBDQTCCAiIwDQYJKoZIhvcNAQEBBQAD
ggIPADCCAgoCggIBAPfhMd+2RBjNZpqq0GVUF0kKK72fQxhJbnxgYv7GFpmi69sX
dgeqH9RE07ShTDtkLks9G/GuiXsLEmjSCBDDTwfB3hpbdrZsNQFWOIRHXmU8ykuP
bCd/HVRZGULeWvbt93deEB1el5MpxP9Fs3LKjw7xytbuM/nkGJ4D2R1IHC953FoU
4BYsp+8VB1+7Gh8eKVh+HpmBeEfIB+cuq4FpZKxi+F5J7UjW5yO4SuDcTF4AMY0J
DPuKIy+Og6laNOtDS30P1CUu1N6BwLMYTbeqyYHJ7B3kLWsDceGMqIcxo8zrk1rT
sJctcXHXhB4k2PnVxt8qkQjg2Lo++kU0dFSUyrzvg3WrGypv9vphWMI+vmCjmu2K
0BZLZ4nKshoTX495R6pGbsecGaaGgACB/1NcGI7PVp7spY2ytLvHHZ+Hh446BGFy
AdM8lZCMXEhNftP8RRRVr8mwHHzyIa86r4yk0SkOlXUkNrGdTqqyMSDJ3W7DWGO/
vCObzXiM0aq77ebD/0fE5LsZhEJYx7txF9NA1DoICgHp8zqF35i3UOp4+5IyJ8A9
MjqYcX+LayH06B45bMgTHLmJKcsRYvXAtu+nIvIL0fk4+Ea7kJ7MNx5/udS89b2f
vSFC4hmA3OBDiJqGmldwqJL/HP7RI8O54yj10vpiH4obDo8QgfhKSVoX5HwDAgMB
AAGjggGJMIIBhTAdBgNVHQ4EFgQU6w3OZfRSdXtNs9SzPTDjUBir424wHwYDVR0j
BBgwFoAU7G8ipLME4sFjh+Z3Y+pGaU7u/OswDgYDVR0PAQH/BAQDAgGGMBMGA1Ud
JQQMMAoGCCsGAQUFBwMfMBIGA1UdEwEB/wQIMAYBAf8CAQAwfAYIKwYBBQUHAQEE
cDBuMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wRgYIKwYB
BQUHMAKGOmh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFZlcmlm
aWVkTWFya1Jvb3RDQS5jcnQwSAYDVR0fBEEwPzA9oDugOYY3aHR0cDovL2NybDMu
ZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VmVyaWZpZWRNYXJrUm9vdENBLmNybDBCBgNV
HSAEOzA5MDcGCWCGSAGG/WwKATAqMCgGCCsGAQUFBwIBFhxodHRwczovL3d3dy5k
aWdpY2VydC5jb20vQ1BTMA0GCSqGSIb3DQEBCwUAA4ICAQA6v371ixHAA9WyGlFr
+RvmmqkZZg9pf6+j5sKImeTFAHfYz3TJa2wmDRpZxSRYy9VUFOMPVDEavsJ2i5Ua
jEpkJ/7VHbX60joKBxQHKCbMpbwGen6pTXRaeE6CET2zCMbyiIqT2E6OiBZL8cWT
sgLbdhVKspoOi+c3JwTR4khR24J9IQVxK90Nq3zeciYgBvM3G+ZJtZgkA58CRdex
xVO6O57bwe4ti4rlRgWOGgAFpFrJSD1jqhhHD3MWg17NI4k0ciBPoDHHBAI8hiqg
jPM+y6aEGww7BFSfkp5tl/Aq9uGXCwxNLOc3UlUd8Cc0qH1KfkvjrumVMmJhsk9I
88YefbCuGPZ5Q8V2LIz7LrNDh0VRq/HSENXn1sBGlAFahgUTk/cWJ8nKA+8mHMlE
NGmx205Rtbf9lVL1CbH3QFwlvGEfqoMXw6G9JW2hFQVTKpBKuzjQw43CEw12lstP
oa96ixNAXXVGJsdKpYCqTIWJ0x1DssvG2shvzdHxawvYQ3C+/jaEoQ6bxSIdanI2
NMtBdy9Q0TjDc7uf/eaUYKkP4wskNc1Os23oHllFHVm++8wdDltNulc7B1TXIQ+2
oD5EoULMFSVUHX8gtyd463GgOQtBDwf3aZ4Xe6eDrhdfI/4IW098kVcg+qFO841L
qzFkAKWjJj4KjfrbZX4C0Spfxw==
-----END CERTIFICATE-----';

        $x509 = X509::load($a);

        // the PEM holds LinkedIn's certificate followed by the CA's, and only the first is loaded
        $this->assertSame('LinkedIn Corporation', (string) $x509->getSubjectDNProps('id-at-organizationName')[0]);
    }

    #[Group('github1586')]
    public function testComputeKeyIdentifier(): void
    {
        $key = RSA::createKey(512);
        $x509 = new X509($key->getPublicKey());
        $id = $x509->createSubjectKeyIdentifier();

        // @phpstan-ignore method.alreadyNarrowedType (Preserve the key-identifier test assertion.)
        $this->assertIsString($id);
        $this->assertInstanceOf(OctetString::class, $x509->getExtension('id-ce-subjectKeyIdentifier')['extnValue']);
    }

    #[Group('github1665')]
    public function testImplicitV1(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIDZDCCAkwCCQDIda+OHQTFSTANBgkqhkiG9w0BAQsFADB0MQswCQYDVQQGEwJE
RTEMMAoGA1UECAwDc2RmMQ4wDAYDVQQHDAVzZ3J3ZTEOMAwGA1UECgwFZXJncmUx
DDAKBgNVBAsMA2VyZzEMMAoGA1UEAwwDd3JnMRswGQYJKoZIhvcNAQkBFgxqYWRm
c0BzZGYuZGUwHhcNMjEwNTI2MTIxMTQwWhcNMjIwNTI2MTIxMTQwWjB0MQswCQYD
VQQGEwJERTEMMAoGA1UECAwDc2RmMQ4wDAYDVQQHDAVzZ3J3ZTEOMAwGA1UECgwF
ZXJncmUxDDAKBgNVBAsMA2VyZzEMMAoGA1UEAwwDd3JnMRswGQYJKoZIhvcNAQkB
FgxqYWRmc0BzZGYuZGUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCy
Cdw2oh1mLuMq9icQWkv1Sgt1p4RhwAeiYcqo/lm0VAf3LjPDDCccXmwFUEQJ2g8r
UPmvazT0IaYytsPGlNCS2nA+OyY/NBySpBcksiQHEfmrW04/jsoJ2oql+BCWkGsF
dAewCWpzvL8RZxoKYlZwBfvyDn4QFn1TsuCxnHdKvrcpvzaQcfBcJT8P39TFTlUc
mBoa3Y/iIULlvwk3w+1LjY7gnNDqNyGaOSZpfpliTxwvIK/PJbStD0srT+voSPZW
4Xt1oOxqmdFvTL+6H6xT/HrEfwtN/+bU1ZmY23Kcq21sczy4dvglrnPqmRUVjoL8
qs/qT8GNZmvZxB5dLXbfAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAH5ciSY+dD+H
CmnMHmZwyE1q3QifO/qiygNeosnth6dYI+JxR9aAJKB6vnBQl3IReeoniaSH/iaH
DthLeo0haSb5d3P911wPmw3gut7ungnQ1X/HHroDL6UASj+x2Dux04w7Q3YNyqGT
OObFmWs68kxLV3V0TDYNjz+nU4wVqFDKlehdoDm4Q/uq2FIRbU/qWS61sxI/s+Pg
42cGvzZe673OZgtOIDuRo/8Ahe/Vc285nbuMRMTWIs9e5fGSW8b6gVmKhBUmIFGj
bMgrc775Q3t4hkitEymosEiqHsj7YM6EpgHZwke+CNdybIUw+u9L3xxOl4mEeY6l
itRo91vT68U=
-----END CERTIFICATE-----');
        $this->assertEquals('v1', $x509['tbsCertificate']['version']);
    }

    #[Group('github1657')]
    public function testSignWithEncryptedPSS(): void
    {
        $private = PublicKeyLoader::load('-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIDHTBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQI/ztYS981c5ICAggA
MAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAECBBDIhjZywtTXKRxXbh8zBPXGBIIC
wOP3olf5aArfp+0Fl65aTjRDQOb6YTGhpN2c0Of4hTIcKrGgaSeVv2vEUwUz2s4V
r/xQkK0vtxMvAOgIHy1b0Z/Nm4hyP2tg0TkjzXjrX5Bt0O+WsZKIJHAA15T9zlMl
96hcev5GldiwLI5IMKiSByecT0N9UPGansngGEZ8fyw/fl0nhsilC76DHRg2IHKm
eHMkRj9iZvulpeDCvSlDA8tczI9wRryA1ppxWwkvTjWbEbMKrF17Yva7G2lwo6YN
s4tJ8fh7Dl1kAH4Nl8N5GAOzkJrc0hkvKOAiHWnpfoveLg2I5rh5vGr7IoRJlkot
zj9i4si1r6/29+u7vA6eYONuDKv9dEHsvko7Z0lRh80vpBR+6qQCqrrIVXFF2sjD
Qnn/B/tNcZpTOga5ohqWzvqT8pWgw5qHCul+xIowUDScJsGx8akJ2XRHICm9FZLo
NCaGo+40JDH6647lIBqYmfJ6Vifxq2cMGse14H4lxtpmf7pl8/SnzMHsf3WAj3mG
rgWXqSLy4YJMstYCo1B1oZze+clTrv/V4FtXoTjzUawOMV+cJYQtU7sz6cbxSKrG
U82LEHrKMl5BvIPYQOXegTdkkQ92etZEaQ74o2ycHY6PmRwTOLJ1uxgqjXQa9IHE
I1Zzdx+RLGJoBacqYn20PTl1F1cqItTfJb885lTNh6IzfsYlk1FNM+vu+lA7OFuv
mKExsRhEvgD2LXsW/5db8diOf34H0K+gimhnC5/TxEzOA8w0Y6+uIJieXzn3lQKu
CL6PqVQYO3S6DI4uPngGwxauvbnC6lsl2OYBpVyAUl2fprmhhwE2ISSF7cYdA+Qk
52CTxJj75d7fkutTpSXSj/hz91Gmjv5MDBTti1VLoM7uu9v038Mt6yPq+7mYbxlj
qL1996ArZnIyIcn+OeOgEriypYL9GUkFdJX1jhEHJuZY
-----END ENCRYPTED PRIVATE KEY-----', 'demo');
        $this->assertInstanceOf(RSA\PrivateKey::class, $private);

        $subject = new X509($private->getPublicKey());
        $subject->addDNProp('id-at-organizationName', 'phpseclib demo cert');
        $private->sign($subject);

        // @phpstan-ignore method.alreadyNarrowedType (Keep certificate serialization coverage.)
        $this->assertIsString("$subject");
    }

    #[Group('github1676')]
    public function testMalformedExt(): void
    {
        $a = '-----BEGIN CERTIFICATE-----
MIIDtjCCAmmgAwIBAgIUOynecffcNv1/7oqCfu98x899PhwwQgYJKoZIhvcNAQEK
MDWgDTALBglghkgBZQMEAgGhGjAYBgkqhkiG9w0BAQgwCwYJYIZIAWUDBAIBogMC
ASCjAwIBATAcMRowGAYDVQQKDBFwaHBzZWNsaWIgQ0EgY2VydDAeFw0yMTA2MjUw
MTQ1MjlaFw0yMjA2MjUwMTQ1MjlaMBwxGjAYBgNVBAoMEXBocHNlY2xpYiBDQSBj
ZXJ0MIIBVzBCBgkqhkiG9w0BAQowNaANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3
DQEBCDALBglghkgBZQMEAgGiAwIBIKMDAgEBA4IBDwAwggEKAoIBAQCm8w3WEr4t
rbTaAHLI4uAGkZ5mJG8tgThw/qlADPZODjyJtNBZ1i39URXkHa4jdTfLMaCg8aWp
6eouRnNftUktmM4lG3j1JF6Cq2SkF93zJ2RZq3Ldpnv1jXS9qmtsndSzElria6f7
qY3c63S0YFYvNLmMd5lECPYuS3fj0DcPp1Gyy1GnfjSu6OyP34gtjOpZ3bSQmpTg
78HllRZiq6vQIAw6Svoi4Ih573PGRjVHbh/KP5/4gP0ClW+qGjR+qJinmBSOISRU
RSP3Yqh1eSo/gdqOfe+8g7ffTdsZ77xzP2nwq9wsmSyFh/jbQyG05R1cC0zGfBdo
3sDkSw5KDMQzAgMBAAGjUTBPMAsGA1UdDwQEAwIBBjAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBTsxDp1d394JKfAJZOuA9YQSvtvWjAQBggrBgEFBQcBAQEB/wQB
ADBCBgkqhkiG9w0BAQowNaANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3DQEBCDAL
BglghkgBZQMEAgGiAwIBIKMDAgEBA4IBAQCF8DNkkP5z2mkHoo0SvoUpscbaSpXF
jjMpLsQwdhar1jbrEIEQpSGsZlmxpGroBj91wQLjJv7godfFC6b2T4cRcj5NZAEI
ZyoxrfZ0WU609ZAKFooYwEA2nLAG8Y4ygD5adT45MhmqKs79p4uaG5Z78zQrkUYY
d9BtBm0pyZ513s+KW/keUxVKlHnnxdV9FIis0S/d74mjass4YjPZcWnss6TBfIyD
EbQ5UK6Zu74q0lQLp7t14zSQ2B5tclVnM7jY0RiRzpLgDCq3kpbaw6KvFzH9lfPP
BbNA6tFZAwLoX18R6yEmzHAQ+R2Eliiaz7mgQ+M2d0ec6qQJFoO7aJsX
-----END CERTIFICATE-----';

        $extensions = X509::load($a)->toArray(true)['tbsCertificate']['extensions'];

        // the authorityInfoAccess value is a lone 0x00 byte, too short to decode, so it's kept as is
        $this->assertSame('id-pe-authorityInfoAccess', $extensions[3]['extnId']);
        $this->assertSame("\0", $extensions[3]['extnValue']);
    }

    public function testWildcardCert(): void
    {
        $cert = '-----BEGIN CERTIFICATE-----
MIIKqDCCCZCgAwIBAgIQAZ3dCTUFVNcaZ4TM/m6DFTANBgkqhkiG9w0BAQsFADBY
MQswCQYDVQQGEwJCRTEZMBcGA1UEChMQR2xvYmFsU2lnbiBudi1zYTEuMCwGA1UE
AxMlR2xvYmFsU2lnbiBBdGxhcyBSMyBEViBUTFMgQ0EgMjAyMyBRMzAeFw0yMzA5
MTIxOTM4MDVaFw0yNDEwMTMxOTM4MDRaMBIxEDAOBgNVBAMMB2Nubi5jb20wggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDsZniL9RpV7hDYPJvS4TGa39w5
BLHGsPhi4lV4HVtyIme0/NMMmszIeNoY+aaDSM2dn0gw29GIq1prZSAQK8BgDU6a
otU5mWG8J+xABnn75DQ1BHjXZFl4EfjL4mIhMaVY34O+0wG06owvFDUgxRzYnwlb
y6WEJfTRyv70MF6EIq0zZxW2cMgfyuq8ZEtgYddSr4I/2/xVxACBUDFYNqYbr9AR
qmJKvzglrSYULaBJ84oY3RnBnDCVUkMW3qYT1mIDop+Jz4wLyMyvHq0QA0wY/BhI
ByhJTkdQy7xH2N8O2MohQmaVo6x6w01cqsZyIHND1JSL3lAJiMtU8aMl3+edAgMB
AAGjggeyMIIHrjCCBGcGA1UdEQSCBF4wggRaggdjbm4uY29tgg0qLmFwaS5jbm4u
Y29tggwqLmFwaS5jbm4uaW+CHSouYXBpLmVsZWN0aW9udHJhY2tlci5jbm4uY29t
ghYqLmFwaS5wbGF0Zm9ybS5jbm4uY29tghAqLmFyYWJpYy5jbm4uY29tghQqLmFy
dGVtaXMudHVybmVyLmNvbYIPKi5ibG9ncy5jbm4uY29tghgqLmNsaWVudC5hcHBs
ZXR2LmNubi5jb22CCSouY25uLmNvbYIIKi5jbm4uaW+CDyouY25uYXJhYmljLmNv
bYIOKi5jbm5tb25leS5jb22CESouY25ucG9saXRpY3MuY29tghYqLmNvbmZpZy5v
dXR0dXJuZXIuY29tghEqLmRhdGEuYXBpLmNubi5pb4IRKi5lZGl0aW9uLmNubi5j
b22CFyouZWRpdGlvbi5pLmNkbi5jbm4uY29tghwqLmVkaXRpb24uc3RhZ2UubmV4
dC5jbm4uY29tgh0qLmVkaXRpb24uc3RhZ2UyLm5leHQuY25uLmNvbYIdKi5lZGl0
aW9uLnN0YWdlMy5uZXh0LmNubi5jb22CEyouZWxlY3Rpb25zLmNubi5jb22CGSou
ZWxlY3Rpb250cmFja2VyLmNubi5jb22CDCouZ28uY25uLmNvbYIPKi5pLmNkbi5j
bm4uY29tghYqLm1hcmtldHMubW9uZXkuY25uLmlvgg8qLm1vbmV5LmNubi5jb22C
DioubmV4dC5jbm4uY29tghYqLm9kbS5wbGF0Zm9ybS5jbm4uY29tgg8qLm91dHR1
cm5lci5jb22CEioucGxhdGZvcm0uY25uLmNvbYIfKi5zZWN0aW9uLWNvbnRlbnQu
bW9uZXkuY25uLmNvbYIUKi5zdGFnZS5uZXh0LmNubi5jb22CFSouc3RhZ2UyLm5l
eHQuY25uLmNvbYIVKi5zdGFnZTMubmV4dC5jbm4uY29tghEqLnN0ZWxsYXIuY25u
LmNvbYIUKi50ZXJyYS5uZXh0LmNubi5jb22CECoudHJhdmVsLmNubi5jb22CEyou
d3d3LmkuY2RuLmNubi5jb22CD2FwaS5ldHAuY25uLmNvbYIWY2xpZW50LmFwcGxl
dHYuY25uLmNvbYINY25uYXJhYmljLmNvbYIMY25ubW9uZXkuY29tgg9jbm5wb2xp
dGljcy5jb22CDWRjZmFuZG9tZS5jb22CHGdyYXBocWwudmVydGljYWxzLmFwaS5j
bm4uaW+CFGkuY2RuLnRyYXZlbC5jbm4uY29tghlwcmV2aWV3LmRldi5tb25leS5j
bm4uY29tghhwcmV2aWV3LnFhLm1vbmV5LmNubi5jb22CGXByZXZpZXcucmVmLm1v
bmV5LmNubi5jb22CG3ByZXZpZXcudHJhaW4ubW9uZXkuY25uLmNvbYIacHJldmll
dzIucmVmLm1vbmV5LmNubi5jb22CD3VuZGVyc2NvcmVkLmNvbTAOBgNVHQ8BAf8E
BAMCBaAwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMB0GA1UdDgQWBBT9
Fy8eFhWRk9UjmQVNdVD8lZEhFTBXBgNVHSAEUDBOMAgGBmeBDAECATBCBgorBgEE
AaAyCgEDMDQwMgYIKwYBBQUHAgEWJmh0dHBzOi8vd3d3Lmdsb2JhbHNpZ24uY29t
L3JlcG9zaXRvcnkvMAwGA1UdEwEB/wQCMAAwgZ4GCCsGAQUFBwEBBIGRMIGOMEAG
CCsGAQUFBzABhjRodHRwOi8vb2NzcC5nbG9iYWxzaWduLmNvbS9jYS9nc2F0bGFz
cjNkdnRsc2NhMjAyM3EzMEoGCCsGAQUFBzAChj5odHRwOi8vc2VjdXJlLmdsb2Jh
bHNpZ24uY29tL2NhY2VydC9nc2F0bGFzcjNkdnRsc2NhMjAyM3EzLmNydDAfBgNV
HSMEGDAWgBTtoOYBBT40ghqkT1/FvRFBqt/zYTBIBgNVHR8EQTA/MD2gO6A5hjdo
dHRwOi8vY3JsLmdsb2JhbHNpZ24uY29tL2NhL2dzYXRsYXNyM2R2dGxzY2EyMDIz
cTMuY3JsMIIBfgYKKwYBBAHWeQIEAgSCAW4EggFqAWgAdQDuzdBk1dsazsVct520
zROiModGfLzs3sNRSFlGcR+1mwAAAYqK5qvdAAAEAwBGMEQCIE08u4H1qqO/W1OP
YxuxGftmdYvpngZDDBIKPJtwCB1qAiBjpQIgGnsX7H5wVWzxZtpff+gB6a9V+VGx
YY6hTg5eSAB2AD8XS0/XIkdYlB1lHIS+DRLtkDd/H4Vq68G/KIXs+GRuAAABiorm
rCoAAAQDAEcwRQIhAKgfE42oSB7890qz2OJXfydLzubHcsHtPNbO43Z3IsczAiBX
bvuajpVoxMlYmMHhiVS4/qF9Wd1nACXQBy3KaTen8AB3AHb/iD8KtvuVUcJhzPWH
ujS0pM27KdxoQgqf5mdMWjp0AAABiormrGkAAAQDAEgwRgIhAOCBs1ExXErb1s3+
mI53aclpYutFJSWHmbnxbw5lULlEAiEAsrJQzWT2E4w5xcoeC0Zt+nMubTJG2BG7
2KKQnHPiNlswDQYJKoZIhvcNAQELBQADggEBAGMUNah4Pw60DYWQbtlH0jFYdvNM
s+Vsh27OQEYbhE2itGWs0JvvQUDst7Y+jMHPre5NZtdmr1RnmQFoVofTvwxQxtJ4
VOqJfh2X1LTv4VrZI9m6lBLN729CDO/TKeVP9hiflVqe7faAXT8KBEFwPWE5If+z
VqSx3vPmDx+RM7OXYrVzhEmhVVjRq7yANUF+oxW64zK4zsNzYGUAyp1gmInaXKN5
XSRklj10ZrVHcd0XLuAME/9+54Bm7TvRfI46hfCfu6FbQPIX3gg+5j+MZJSdIuQJ
dzXhMVAQYlpu27381/Ts2SuDx6v/cZ8lV8D5o/xTtCpWAnLxM2bxSyVnYbk=
-----END CERTIFICATE-----';

        $x509 = X509::load($cert);

        $this->assertTrue($x509->validateURL('https://asdf.cnn.com/'));
        $this->assertFalse($x509->validateURL('https://asdf.cnn2.com/'));
    }

    #[Group('github1943')]
    public function testWeirdCharsCert(): void
    {
        $cert = '-----BEGIN CERTIFICATE-----
MIIDtTCCAp2gAwIBAgICECEwDQYJKoZIhvcNAQELBQAwYzELMAkGA1UEBhMCVVMx
ITAfBgNVBAoTGFRoZSBHbyBEYWRkeSBHcm91cCwgSW5jLjExMC8GA1UECxMoR28g
RGFkZHkgQ2xhc3MgMiBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTAeFw0xNjAyMDcx
NzI0MDBaFw0yNDAxMDYwNjQ0NThaMHkxCzAJBgNVBAYTAlVTMQswCQYDVQQIEwJD
QTEWMBQGA1UEBxMNTW91bnRhaW4gVmlldzEUMBIGA1UEChMLR29vZ2xlIEluYy4x
GDAWBgNVBAsTD0dvb2dsZSBSZXNlYXJjaDEVMBMGA1UEAxQMKi5nb29nbGUuY29t
MIIBIDANBgkqhkiG9w0BAQEFAAOCAQ0AMIIBCAKCAQEAxUWTaM/RKjoA8urhPYXr
Nh2Oz9HA88XkFIxhD3pm80wBlTTTnymSJJVWKpEJO7OyengVFRIv7U19VAFd8VCh
TCiFl7a4hsiWWQi3zh/NYgj0BnweNriblknBKTze6te1DP8otZ22qBUmhCR27aER
MWE9urWLwMIuJN/hxK234MljS9lBB3fv52RrZzSftga/P5zK34ZOlbnGcLbtoKR3
p0uWakBZM8u/665hQ4u4+YkA2kJy5YSF6wXpYKl29/mj1w9ODJTUFj3KmliiGXeo
2IhYLu4Pq52D7OKjDvKZRKK6tOM8Pii1c310ljlCewCuF/Oy/ygbNmaJG7J8/jTA
pwIBA6NfMF0wDAYDVR0TAQH/BAIwADANBgNVHREEBjAEggJhKzAdBgNVHQ4EFgQU
Zd/yRfldVXIxnAKzGaO6vZrb2XswHwYDVR0jBBgwFoAU4J1tAjJyIZ/+BvOatp4W
N1Fo5MMwDQYJKoZIhvcNAQELBQADggEBAAcwSIxKQegRqCs7adDb3VbqP1Ld0dA6
FydwendbN1P4NaqqdM89NhpOVZ5g60eM4sc08m5oZIMWqjwp3Gyf2pqM2FMQ02zi
1lMRb+t9rtjtZXCdcTjuwySYXw7M7NM0Lxhv7yN9+Vben1RTBWFghk8y4t6sai5L
68hFu+fkQzKIpHE/9cdBS+rtqyCrNit3kvqVhVpGECTS2flTBHnCe7mINojSTOsB
JYhGgW6KsKViE0hzQB8dSAcNcfwQPSKzOd02crXdJ7uYvZZK9prN83Oe1iDaizeA
1ntA2AzsC0OGg/ekAnAlxia3mzcJv0PgxRpSG7xjWSL+FVFTTs2I/wk=
-----END CERTIFICATE-----';

        $x509 = X509::load($cert);

        $this->assertFalse($x509->validateURL('https://aa'));
    }

    // from CVE-2024-27354
    public function testLargeInteger(): void
    {
        // cert has an elliptic curve public key with a specified curve (vs a named curve) with
        // an excessively large integer value
        $cert = file_get_contents(__DIR__ . '/mal-cert-01.der');

        $x509 = X509::load($cert);
        $this->expectException(UnexpectedValueException::class);
        $x509->getPublicKey();
    }

    // from CVE-2024-27354
    public function testLargeInteger2(): void
    {
        // cert has an elliptic curve public key with a specified curve (vs a named curve) with
        // an excessively large integer value
        $cert = file_get_contents(__DIR__ . '/mal-cert-01.der');

        ASN1::enableBlobsOnBadDecodes();
        $x509 = X509::load($cert)->toArray();
        $this->assertInstanceOf(Element::class, $x509['tbsCertificate']['subjectPublicKeyInfo']['algorithm']['parameters']);
        ASN1::disableBlobsOnBadDecodes();
    }

    #[Group('github2051')]
    public function testRSACertWithECSDASig(): void
    {
        // a secp256r1 key
        $CAPrivKey = PublicKeyLoader::load('-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYZs/Y9XurjuN8SQ5
7Fyy1mTgHjFsdt0/3mOH7pfUbh6hRANCAASnmS1cmSu9dHOYrBg9aJRBs3PLPK62
 u0s8T1gmnGIpKMyrHC3Sh6V2UczDODqpMXYiAsP6iPhiaq/3MmuhA0UA
 -----END PRIVATE KEY-----');
        $this->assertInstanceOf(EC\PrivateKey::class, $CAPrivKey);
        $CAPubKey = $CAPrivKey->getPublicKey();

        $ca = new X509($CAPubKey);
        $ca->addDNProp('id-at-organizationName', 'phpseclib CA cert');
        $ca->setEndDate('lifetime');
        $ca->makeCA();
        $CAPrivKey->sign($ca);

        // a 2048-bit private key
        $privKey = PublicKeyLoader::load('-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDCgThSXWv0segP
h6PkuQOp8Hl7vB/M6KBrpY+igKOG5IbXO6Fkhw/1nmgswa4tUu9b8Co9/HPDX/0X
owHoZuriLQluPdFAl9TJsiL4Etjui/vCzmvtAHlC6N8MjhpXJj/1gdX3sEwhTfnw
zAqQrR7SxIcoX4zHxHfQxsbR9my6x4HYSKVOEmJtDcTenaDXVqrHfzsc7FIAouSd
UL2TxrgalyrKZce50iF/1SoXLvD0XxXgJZhVkMzcsycNMf4a5+xDQOaAl31DeSYT
/x2CamRVBE3F+Tg1cegXBm6Dxhl5+TXgAhduFlBqlp8BMGlpE2lDdNpBYbDKGJs7
LMdV+pN7AgMBAAECggEADHgvTax6ks3jBDfcbHnl/7uQdjvJyB+zxSLwkejwUuIM
uPi0MJcuET+OCyyBh5tVCA5eDupD26coOR80rJsIfOaJP72L0DnLpQCcGE5RBP4J
zmRAbAnHPGBkiFAF5Udo+0rPFlmBj/MJToQuOzc2DioWRiLWCiqQydwse+Jx9wld
rJQ5WJfDGWV1T4nm88uzCDoMST6/7drwXNtyAEUHglcxnTj76t5AJ9YfI6FTiK64
8tTjBr2f7D0uTsCw7ueDynNTTwGIvyH1UaLTfrdTq/Cfki8ztyCvPgBItgVlgAD5
s85XXE4hqWKRgxJTG0OExyxeSLMpvbsVU/60Y/PcuQKBgQDlr2x77yuz3tIkXO+j
50exlhCH5/iuAQ9vw8QUQlde63B86U9/Y8SYS0kd1CdmHPNaeve4frmleY1iWAfC
AUAUaccKONlNbcVgcBzv7HXK+QmhRCb7EGGKFeb1O3oc1t8F1FRCa3hCtPchAVbu
PGIL6E3VwO36XYDXfS+jAZVIQwKBgQDYyfd+WYCM6YixDKZAGgfLSU/1sdt4lDGe
elObx0XeO+8kylqbk41WI92a4pQRnpZgHiyx48dsfa0vEO0zkGmfANxO/g6RxUTZ
zW3qGj8njhtsY6ymmHj+Ncu9/lnY6EpfCVSelxsVz+5XufjZfWNHj8mdEWDzFkuZ
BmcjQPlQaQKBgQDHfv3wC4Xe/ktx8BLpPuojkh8bnF1/7UXWIqh9nD29ISwcIp29
HQ/V45ZHRU1PQRgR37qoUdG3q4MlByb92A4rbNDHzSbZPN3x7I8FyVFqkbJOkx50
dP7zbCClohpnUC54Jrtk0WmsLvhzf3FdDa9vfj+UyLUq/+n3wTEOGULrdwKBgAGT
FfUY+VIMsC15BgwZJE1Zrvb937Y0fVfFU64h+GPw03/U6GuQ2snxYL6rPqASIs13
6qMwIFatYwCggtiJB/tbqj34omp0oFdkopO8tRC4e4KCBtL+8IIIKf6rRkPJDCE8
lBzCxDOYWwbQFvqdaocuiCxX3/hkBRCLd1xOMIFhAoGAanaZkg7wogxseU0CDQWr
ek+8xhvMsVmSs20JhR0WWUxNxZblKCJOMTzDnNxTajl8OeGfHLJER20aubB08/Fh
3XTCUzLk69tfwhvGTVorZ+bQTAM1X18nzD89J03g/IaHxxR/nyB39Yq8yqNvuP0D
 Zf+6b317dHQhk60gz+CIt8s=
 -----END PRIVATE KEY-----');
        $this->assertInstanceOf(RSA\PrivateKey::class, $privKey);
        $privKey = $privKey->withPadding(RSA::SIGNATURE_PKCS1);
        $pubKey = $privKey->getPublicKey();

        $cert = new X509($pubKey);
        $cert->addDomains('whatever.com');
        $cert->setEndDate('lifetime');
        $CAPrivKey->sign($cert);

        $cert = $cert->toArray();

        $this->assertFalse(isset($cert['signatureAlgorithm']['parameters']));
        $this->assertFalse(isset($cert['tbsCertificate']['signature']['parameters']));
    }

    #[Group('github1027')]
    public function testInfiniteLoop(): void
    {
        $cert = '-----BEGIN CERTIFICATE-----
MIIGzTCCBbegAwIBAgIIIBEEIJIEBAEwCwYJKoZIhvcNAQELMHUxCzAJBgNVBAYT
AlJPMR0wGwYDVQQKDBRDZW50cnVsIGRlIENhbGN1bCBTQTEUMBIGA1UECwwLQ2Vy
dERpZ2l0YWwxMTAvBgNVBAMMKENlcnREaWdpdGFsIE5vblJlcHVkaWF0aW9uIENB
IENsYXNzIDQgRzIwHhcNMTYwNjA5MjEwMzA5WhcNMTcwNjA5MjEwMzA5WjBwMQsw
CQYDVQQGEwJSTzEdMBsGA1UECgwUQ2VudHJ1bCBkZSBDYWxjdWwgU0ExFDASBgNV
BAsMC0NlcnREaWdpdGFsMSwwKgYDVQQDDCNDZXJ0RGlnaXRhbCBWYWxpZGF0aW9u
IEF1dGhvcml0eSBHMjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALx1
4gvGI0v0i01Fqtp9ZlNhh+jSInff9Pjh2G9gJ9/M2gRO3FXSv4g9swuw4I/0rphX
CdeQBdKYAintKBSsP6pUHS0TokSVhhj8zFiYPrusPTmMq5FprY8iWn0Fr2daLGxB
QS8Q6vCu30rczLFL2XqZBmHvMJTAe+o95Y+M3NVY7V5KQ+Jhy/1u5lTiOlDnV72a
GK05Mre2EWdAS/a1P6mnsTPV1oTPJb4yH/GUD/Qi9Zzz3ZUUcDbXwHH0GEqsWJyu
A8RpieqfpkZl2Z3kt8KTYoTLwqVg+pGPzmKHxWbBbtCNVPpctvwheLBfNeGR85gn
/u9NsCmOBOk2OZf1Fq8CAwCxY6OCA2gwggNkMIGIBggrBgEFBQcBAQR8MHowOgYI
KwYBBQUHMAGGLmh0dHA6Ly9ub25yZXB1ZGlhdGlvbmcyLmNlcnRkaWdpdGFsLnJv
L2NhL29jc3AwPAYIKwYBBQUHMAKGMGh0dHA6Ly9jZXJ0cy5jZXJ0ZGlnaXRhbC5y
by9ub25yZXB1ZGlhdGlvbmcyLmNydDCBswYDVR0jBIGrMIGogCD2bp4Ayiw1n6YC
yyc9vduqYmeMvt/20TXxx8DNzt/FJaF8pHoweDELMAkGA1UEBhMCUk8xHTAbBgNV
BAoMFENlbnRydWwgZGUgQ2FsY3VsIFNBMRQwEgYDVQQLDAtDZXJ0RGlnaXRhbDE0
MDIGA1UEAwwrQ2VydERpZ2l0YWwgUm9vdCBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0
eSBHMoIGIBEEIJICMCkGA1UdDgQiBCAsUTcCCeWYU5wAXqO974X+iESFznjE5bvY
3/B8dozrvjCBjAYDVR0gBIGEMIGBMEEGCysGAQQBgvYaAQEEMDIwMAYIKwYBBQUH
AgEWJGh0dHA6Ly93d3cuY2VydGRpZ2l0YWwucm8vcmVwb3NpdG9yeTA8BgZngQwB
AgIwMjAwBggrBgEFBQcCARYkaHR0cDovL3d3dy5jZXJ0ZGlnaXRhbC5yby9yZXBv
c2l0b3J5MIHZBgNVHR8EgdEwgc4wgcuggciggcWGLmh0dHA6Ly9jcmwuY2VydGRp
Z2l0YWwucm8vbm9ucmVwdWRpYXRpb25nMi5jcmyGgZJsZGFwOi8vbGRhcC5jZXJ0
ZGlnaXRhbC5yby9jbj1DZXJ0RGlnaXRhbCBOb25SZXB1ZGlhdGlvbiBDQSBDbGFz
cyAzIEcyLG91PUNlcnREaWdpdGFsLG89Q2VudHJ1bCBkZSBDYWxjdWwgU0EsYz1S
Tz9jZXJ0aWZpY2F0ZVJldm9jYXRpb25MaXN0O2JpbmFyeTBHBgNVHREEQDA+oCUG
CisGAQQBgjcUAgOgFwwVb2ZmaWNlQGNlcnRkaWdpdGFsLnJvgRVvZmZpY2VAY2Vy
dGRpZ2l0YWwucm8wEwYDVR0lBAwwCgYIKwYBBQUHAwkwDwYJKwYBBQUHMAEFBAIF
ADAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIGwDALBgkqhkiG9w0BAQsDggEB
AGISZKF5Ml1xDAF576/efEv5FvZdDHDzJUw/bWlYMzhAwmTl7KDH8fJj82hMJxX1
Sjqq90pg6I1uZc839im1Ldgfc9CmKW8sAX0qX+ib62cipslnBl7gWPPS5FY6Tr7w
8nxdo8Q5Y9LYMTP7IknFKLVShkeLLMEv0TdlsQuCGb7utE51BJY9zhPFDAJxiFBu
lzm2/YPTGBgHcNVgYbiklDpsv1ROsNJK8IYXwUAlLZQCTyXTp06OBuN6Nst//LwY
WtMVvkUEMfjfJl3Vj2xHudqZZRE0qFopXAvrysgEzztpQ8nQMbCAoaHzrlhtCC1G
XPKVItoiHkqP9zckhd6b4ho=
-----END CERTIFICATE-----';

        $x509 = X509::load($cert)->toArray(true);

        $this->assertSame('CertDigital Validation Authority G2', $x509['tbsCertificate']['subject']['rdnSequence'][3][0]['value']);
        $this->assertCount(10, $x509['tbsCertificate']['extensions']);
    }

    public function testLooseDNComparison(): void
    {
        X509::looseDNComparison();
        X509::ignoreKeyUsage();
        X509::ignoreBasicConstraints();
        $x509 = new X509();
        $x509->addDNProp('O', 'phpseclib test');
        // by default DN's are added as UTF8Strings, if the type is not explicitly specified
        $this->assertInstanceOf(UTF8String::class, $x509->getSubjectDNProps('O')[0]);
        $this->assertInstanceOf(UTF8String::class, $x509->getIssuerDNProps('O')[0]);
        $this->assertTrue($x509->isIssuerOf($x509));
        $x509->removeSubjectDNProps('O');
        $this->assertFalse($x509->isIssuerOf($x509));
        $x509->addSubjectDNProp('O', new PrintableString('phpseclib test'));
        $this->assertInstanceOf(PrintableString::class, $x509->getSubjectDNProps('O')[0]);
        $this->assertInstanceOf(UTF8String::class, $x509->getIssuerDNProps('O')[0]);
        $this->assertTrue($x509->isIssuerOf($x509));
        X509::strictDNComparison();
        $this->assertFalse($x509->isIssuerOf($x509));
        // restore orig validation behavior
        X509::checkKeyUsage();
        X509::checkBasicConstraints();
    }

    public function testSetPostalAddress(): void
    {
        $x509 = new X509();
        $address = [
            'John Doe',
            '111 Anywhere St',
            'New York, NY 10001',
        ];
        $x509->addDNProp('id-at-postalAddress', $address);
        X509::load("$x509");
        $result = $x509->getDNProps('id-at-postalAddress')[0];
        foreach ($address as $i => $expected) {
            $this->assertSame($expected, (string) $result[$i]);
        }
    }

    public function testExtensionManagement(): void
    {
        $cert = '-----BEGIN CERTIFICATE-----
MIIDtTCCAp2gAwIBAgICECEwDQYJKoZIhvcNAQELBQAwYzELMAkGA1UEBhMCVVMx
ITAfBgNVBAoTGFRoZSBHbyBEYWRkeSBHcm91cCwgSW5jLjExMC8GA1UECxMoR28g
RGFkZHkgQ2xhc3MgMiBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTAeFw0xNjAyMDcx
NzI0MDBaFw0yNDAxMDYwNjQ0NThaMHkxCzAJBgNVBAYTAlVTMQswCQYDVQQIEwJD
QTEWMBQGA1UEBxMNTW91bnRhaW4gVmlldzEUMBIGA1UEChMLR29vZ2xlIEluYy4x
GDAWBgNVBAsTD0dvb2dsZSBSZXNlYXJjaDEVMBMGA1UEAxQMKi5nb29nbGUuY29t
MIIBIDANBgkqhkiG9w0BAQEFAAOCAQ0AMIIBCAKCAQEAxUWTaM/RKjoA8urhPYXr
Nh2Oz9HA88XkFIxhD3pm80wBlTTTnymSJJVWKpEJO7OyengVFRIv7U19VAFd8VCh
TCiFl7a4hsiWWQi3zh/NYgj0BnweNriblknBKTze6te1DP8otZ22qBUmhCR27aER
MWE9urWLwMIuJN/hxK234MljS9lBB3fv52RrZzSftga/P5zK34ZOlbnGcLbtoKR3
p0uWakBZM8u/665hQ4u4+YkA2kJy5YSF6wXpYKl29/mj1w9ODJTUFj3KmliiGXeo
2IhYLu4Pq52D7OKjDvKZRKK6tOM8Pii1c310ljlCewCuF/Oy/ygbNmaJG7J8/jTA
pwIBA6NfMF0wDAYDVR0TAQH/BAIwADANBgNVHREEBjAEggJhKzAdBgNVHQ4EFgQU
Zd/yRfldVXIxnAKzGaO6vZrb2XswHwYDVR0jBBgwFoAU4J1tAjJyIZ/+BvOatp4W
N1Fo5MMwDQYJKoZIhvcNAQELBQADggEBAAcwSIxKQegRqCs7adDb3VbqP1Ld0dA6
FydwendbN1P4NaqqdM89NhpOVZ5g60eM4sc08m5oZIMWqjwp3Gyf2pqM2FMQ02zi
1lMRb+t9rtjtZXCdcTjuwySYXw7M7NM0Lxhv7yN9+Vben1RTBWFghk8y4t6sai5L
68hFu+fkQzKIpHE/9cdBS+rtqyCrNit3kvqVhVpGECTS2flTBHnCe7mINojSTOsB
JYhGgW6KsKViE0hzQB8dSAcNcfwQPSKzOd02crXdJ7uYvZZK9prN83Oe1iDaizeA
1ntA2AzsC0OGg/ekAnAlxia3mzcJv0PgxRpSG7xjWSL+FVFTTs2I/wk=
-----END CERTIFICATE-----';
        $x509 = X509::load($cert);
        $this->assertCount(4, $x509->listExtensions());
        $ext = $x509->getExtension('id-ce-subjectAltName');
        $this->assertEquals($ext['extnValue'], $x509['tbsCertificate']['extensions'][1]['extnValue']);
        $this->assertNotEquals($ext['extnValue'], $x509['tbsCertificate']['extensions'][2]['extnValue']);
    }

    public function testDefaultBoolean(): void
    {
        $cert = file_get_contents(__DIR__ . '/google.crt');

        $x509 = X509::load($cert);
        $this->assertInstanceOf(Boolean::class, $x509->getExtension('id-ce-basicConstraints')['extnValue']['cA']);
    }

    public function testMalformedIssuer(): void
    {
        ASN1::enableBlobsOnBadDecodes();

        $x509 = file_get_contents(__DIR__ . '/google.crt');
        $x509 = ASN1::extractBER($x509);
        $x509[100] = '.';
        $x509 = X509::load($x509)->toArray();
        $this->assertInstanceOf(MalformedData::class, $x509['tbsCertificate']['issuer']);

        ASN1::disableBlobsOnBadDecodes();
    }

    public function testCRLCheck(): void
    {
        $x509 = X509::load(file_get_contents(__DIR__ . '/google.crt'));
        $CRLCache = [];
        $cacheMisses = 0;
        $cacheHits = 0;
        // crl.bin stands in for the CRL at the cert's distribution point, so the test needs no network
        X509::setCRLLookupCallback(function (string $url, BigInteger $serial) use (&$CRLCache, &$cacheHits, &$cacheMisses): bool {
            $this->assertSame('http://crl.thawte.com/ThawteSGCCA.crl', $url);
            if (isset($CRLCache[$url])) {
                $cacheHits++;
            } else {
                $crl = CRL::load(file_get_contents(__DIR__ . '/crl.bin'));
                $CRLCache[$url] = $crl->getRevokedAsArray();
                $cacheMisses++;
            }
            return isset($CRLCache[$url][$serial->toHex()]);
        });

        $validateNonRevokedStatus = new \ReflectionMethod($x509, 'validateNonRevokedStatus');

        $this->assertTrue($validateNonRevokedStatus->invoke($x509));
        $this->assertSame(['hits' => 0, 'misses' => 1], ['hits' => $cacheHits, 'misses' => $cacheMisses]);

        $crl = CRL::load(file_get_contents(__DIR__ . '/crl.bin'));
        $x509->setSerialNumber($crl->getRevokedByIndex(0)['userCertificate']);
        $this->assertFalse($validateNonRevokedStatus->invoke($x509));
        $this->assertValidationError($x509, ValidationErrorReason::Revoked, 0, 'http://crl.thawte.com/ThawteSGCCA.crl');
        $this->assertSame(['hits' => 1, 'misses' => 1], ['hits' => $cacheHits, 'misses' => $cacheMisses]);
    }

    public function testWithPadding(): void
    {
        $private = RSA::createKey(1024);
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->makeCA();
        $private->sign($x509);

        $x509 = X509::load("$x509");
        $publicKey = $x509->getPublicKey();
        $this->assertInstanceOf(RSA\PublicKey::class, $publicKey);
        $this->assertTrue(boolval($publicKey->getPadding() & RSA::SIGNATURE_PSS));

        $private = $private->withPadding(RSA::SIGNATURE_PKCS1);
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->makeCA();
        $private->sign($x509);

        $x509 = X509::load("$x509");
        $publicKey = $x509->getPublicKey();
        $this->assertInstanceOf(RSA\PublicKey::class, $publicKey);
        $this->assertTrue(boolval($publicKey->getPadding() & RSA::SIGNATURE_PKCS1));
    }

    public function testOIDBomb(): void
    {
        $cert = file_get_contents(__DIR__ . '/poc_oid_bomb_50x4096.der');

        $x509 = X509::load($cert);
        $this->expectException(ResourceLimitException::class);
        $x509->toArray();
    }

    public function testRecursiveDepth(): void
    {
        ASN1::setRecursionDepth(1);
        $cert = '-----BEGIN CERTIFICATE-----
MIICADCCAWmgAwIBAgIUJXQulcz5xkTam8UGC/yn6iVaiWwwDQYJKoZIhvcNAQEF
BQAwHDEaMBgGA1UECgwRcGhwc2VjbGliIGRlbW8gQ0EwHhcNMTgwMTIxMTc0NzM0
WhcNMTkwMTIxMTc0NzM0WjAcMRowGAYDVQQKDBFwaHBzZWNsaWIgZGVtbyBDQTCB
nzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAqSrTRQXbUXfHhXKuy+0cb5HnlBXH
OEA2OqywyVKTxqdai/S+6ZfqytC+ukxkrPsGUzOGsAz9ne+R2Rtv/Szl+V8uKAG+
2ktj4iw0JlWvNbdbAONm7N1AcWpPcOI3I+tt4HrAxunTdbBaalavf2eCTpzybtT1
88HLo97eyeUCxUsCAwEAAaM/MD0wCwYDVR0PBAQDAgEGMA8GA1UdEwEB/wQFMAMB
Af8wHQYDVR0OBBYEFCS1BJ12nN8ObQWE4OgOOSH9DxTRMA0GCSqGSIb3DQEBBQUA
A4GBAHkSnlJnlkwDEUcENKWFZpfNgZu9HUvEuLDVOnhvsdd2MDr8EbVbgMHYNWnV
+ZOS/dqbuCd9Vd27JsBC2YHklaq9/V5zMbrEBiMLo5P5WL9qrz0qbmK/aruP+VX7
cKVMm1WnOQd4aQgCvzv2r7/gsdX++496vRpBMTfwa1qLBjG6
-----END CERTIFICATE-----';
        try {
            X509::load($cert)->toArray();
            $this->fail('Expected ResourceLimitException');
        } catch (ResourceLimitException) {
        }
        ASN1::enableBlobsOnBadDecodes();
        $x509 = X509::load($cert)->toArray();
        $this->assertInstanceOf(ExcessivelyDeepData::class, $x509['tbsCertificate']);
        $this->assertInstanceOf(ExcessivelyDeepData::class, $x509['signatureAlgorithm']);
        ASN1::setRecursionDepth(128);
        ASN1::disableBlobsOnBadDecodes();
        $x509 = X509::load($cert)->toArray();
        $this->assertisArray($x509['tbsCertificate']);
    }

    public function testBadElements(): void
    {
        $x509 = new X509();
        $x509['tbsCertificate']['extensions'] = new Element('zzzzzzzzzzzz');
        $x509 = "$x509";
        $this->expectException(UnexpectedValueException::class);
        X509::load($x509)->toArray();
    }

    public function testBadCN(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIICtTCCAZ0CCQDcTlkpIgIQ6TANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAd0
ZXN0LWNhMB4XDTI2MTExMzE0MjE1NloXDTI2MTExNTE0MjE1NlowJzElMCMGA1UE
AwwcYmFuay5pbnRlcm5hbC50ZXN0fGV2aWwudGVzdDCCASIwDQYJKoZIhvcNAQEB
BQADggEPADCCAQoCggEBALoKwh9LHObuXFrWE/Up/IRFeQtQR64OF1TJvX9gXcfp
wunJ9LDh31fglcj+7etbJ36OhrAk5nd2l7GpkYPs5tExf2gpdIUSH3zyPXNVWMgU
N3XgFJtMyTW8gn6Ve/pjRvcFsq7XN+V2F0hnb0iTl6Ta2nf9FzQvvjdz7ymhqPb1
1bbUEAuED8klcYBO+Igwihz8Rsrrlp4RaDOZ+0tmJq8BgQLh5jW/nAfdQk0i8pSA
UC0hevCmG2IRZVIA3xsS5I7LoJe+c6GULAMpO1qFfrpKMwBaND5vVc3hXW+G5w+2
8TIA3dldq4/I5nknS/JEvm6pY+mYF7QRzDFOTf5yjP0CAwEAATANBgkqhkiG9w0B
AQsFAAOCAQEAKEGAq7rvey0pVggLoXwLDk9XQ3D8Nco7X2V1NaF39w0ZGbpManh7
xAkJgBjGFFosFr1yissz/FocKyU1opGeL33duvx0XQ/4RbuJLjJQA7GeZNBlzfJm
3GQmcjsKnkb/efYEkrjLxqfqUwhu2no0DLF0gxEZMtAuJFRA/g6iV7mE8tJ5oZpf
OtsZ2Kk/ePeci0H9BRLY8YDELOCHtjCrgUmlrh211TYMN9XBOSA/vLKvazTlmybC
SGufzep/12RfSMqh1ohXDJBv0hTsXQboEju1Fyde9xD055zUBmFJJIpbjpKpchhD
OxVSACNozMMrZrPHjqK0MHq/oHgwCcXOsA==
-----END CERTIFICATE-----');
        $this->assertFalse($x509->validateURL('https://bank.internal.test/'));
    }

    #[Group('github2289')]
    public function testRSASignatureWithSHA512t(): void
    {
        $private = RSA::createKey(1024)
            ->withPadding(RSA::SIGNATURE_PKCS1)
            ->withHash('sha512/256');
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('O=phpseclib demo');
        $x509->makeCA();
        $private->sign($x509);

        $x509 = X509::load("$x509");
        $this->assertSame('sha512-256WithRSAEncryption', (string) $x509['signatureAlgorithm']['algorithm']);
        $this->assertTrue($x509->validateSignature(false));
    }

    public function testMalformedIPAddressIsKeptAsIs(): void
    {
        // subjectAltName iPAddress of 5 octets and a nameConstraints one of 9: inet_ntop()
        // gave false, which toString() then handed to inet_pton(), a TypeError
        $der = base64_decode(
            'MIIBmTCCAT+gAwIBAgIUeHbRM00J/G/8Gb7o3Zv8Slc3468wCgYIKoZIzj0EAwIwDDEKMAgGA1UE'
            . 'AwwBdDAeFw0yNjEwMjkxNjA1MTZaFw0yNjEwMzAxNjA1MTZaMAwxCjAIBgNVBAMMAXQwWTATBgcq'
            . 'hkjOPQIBBggqhkjOPQMBBwNCAAQVptrPWjqdgp5mJq6IFfnc+beLSTL9t3lqDlmNpCCbWD+avSWC'
            . 'x4Z84F4wzcSlMJ/AUXGkof2YMBKkWvZuKw8co38wfTAdBgNVHQ4EFgQU8EvwqQqWMLd15s5C/y/p'
            . 'KMHcThcwHwYDVR0jBBgwFoAU8EvwqQqWMLd15s5C/y/pKMHcThcwDwYDVR0TAQH/BAUwAwEB/zAQ'
            . 'BgNVHREECTAHhwXAqAABATAYBgNVHR4EETAPoA0wC4cJCgAAAP8AAAABMAoGCCqGSM49BAMCA0gA'
            . 'MEUCIQChATW9wkkr7skTlY27gxcV0f3/EYxN7+jtJgPFVDXDOAIgW1y4WAqZ3JPzr/BKoWlViZM3'
            . 'GGjpHd8NcFvIVgIyjms='
        );
        $x = X509::load($der, ASN1::FORMAT_DER);
        $san = $x->getExtension('id-ce-subjectAltName')['extnValue'];
        $this->assertInstanceOf(Constructed::class, $san);
        $this->assertSame('c0a8000101', bin2hex($san->toArray(true)[0]['iPAddress']));
        $nc = $x->getExtension('id-ce-nameConstraints')['extnValue'];
        $this->assertInstanceOf(Constructed::class, $nc);
        $this->assertSame('0a000000ff00000001', bin2hex($nc->toArray(true)['permittedSubtrees'][0]['base']['iPAddress']));
        $this->assertSame($der, $x->toString(['binary' => true]));
    }

    public function testDNWithAnEmptyRDN(): void
    {
        // subject CN=t with its RDN emptied (SET {}): DN_STRING read $field[0]['type'] of nothing
        $x = X509::load(base64_decode(
            'MIIBjTCCATOgAwIBAgIUeHbRM00J/G/8Gb7o3Zv8Slc3468wCgYIKoZIzj0EAwIwDDEKMAgGA1UE'
            . 'AwwBdDAeFw0yNjEwMjkxNjA1MTZaFw0yNjEwMzAxNjA1MTZaMAIxADBZMBMGByqGSM49AgEGCCqG'
            . 'SM49AwEHA0IABBWm2s9aOp2CnmYmrogV+dz5t4tJMv23eWoOWY2kIJtYP5q9JYLHhnzgXjDNxKUw'
            . 'n8BRcaSh/ZgwEqRa9m4rDxyjfTB7MB0GA1UdDgQWBBTwS/CpCpYwt3XmzkL/L+kowdxOFzAfBgNV'
            . 'HSMEGDAWgBTwS/CpCpYwt3XmzkL/L+kowdxOFzAPBgNVHRMBAf8EBTADAQH/MA8GA1UdEQQIMAaH'
            . 'BMCoAAEwFwYDVR0eBBAwDqAMMAqHCAoAAAD/AAAAMAoGCCqGSM49BAMCA0gAMEUCIQChATW9wkkr'
            . '7skTlY27gxcV0f3/EYxN7+jtJgPFVDXDOAIgW1y4WAqZ3JPzr/BKoWlViZM3GGjpHd8NcFvIVgIy'
            . 'jms='
        ), ASN1::FORMAT_DER);
        $this->assertFalse($x->hasSubjectDNProp('id-at-commonName'));
        $this->expectException(UnexpectedValueException::class);
        $x->getSubjectDN(ASN1::DN_STRING);
    }

    public function testDNValueWithoutAStringForm(): void
    {
        // subject CN with the value BOOLEAN TRUE: "Object of class Boolean could not be converted to string"
        $x = X509::load(base64_decode(
            'MIIBlzCCAT2gAwIBAgIUeHbRM00J/G/8Gb7o3Zv8Slc3468wCgYIKoZIzj0EAwIwDDEKMAgGA1UE'
            . 'AwwBdDAeFw0yNjEwMjkxNjA1MTZaFw0yNjEwMzAxNjA1MTZaMAwxCjAIBgNVBAMBAf8wWTATBgcq'
            . 'hkjOPQIBBggqhkjOPQMBBwNCAAQVptrPWjqdgp5mJq6IFfnc+beLSTL9t3lqDlmNpCCbWD+avSWC'
            . 'x4Z84F4wzcSlMJ/AUXGkof2YMBKkWvZuKw8co30wezAdBgNVHQ4EFgQU8EvwqQqWMLd15s5C/y/p'
            . 'KMHcThcwHwYDVR0jBBgwFoAU8EvwqQqWMLd15s5C/y/pKMHcThcwDwYDVR0TAQH/BAUwAwEB/zAP'
            . 'BgNVHREECDAGhwTAqAABMBcGA1UdHgQQMA6gDDAKhwgKAAAA/wAAADAKBggqhkjOPQQDAgNIADBF'
            . 'AiEAoQE1vcJJK+7JE5WNu4MXFdH9/xGMTe/o7SYDxVQ1wzgCIFtcuFgKmdyT86/wSqFpVYmTNxho'
            . '6R3fDXBbyFYCMo5r'
        ), ASN1::FORMAT_DER);
        $this->assertSame('CN = #0101FF', $x->getSubjectDN(ASN1::DN_STRING));

        // a value that wasn't decoded is written the same way
        $x['tbsCertificate']['subject']['rdnSequence'][0][0]['value'] = new Boolean(false);
        $this->assertSame('CN = #010100', $x->getSubjectDN(ASN1::DN_STRING));
    }

    public function testLifetimeEndDate(): void
    {
        $key = RSA::createKey(1024);
        $cert = new X509($key->getPublicKey());
        $cert->setDN('CN=test');
        $cert->setEndDate('lifetime');
        $key->sign($cert);

        // RFC 5280 4.1.2.5: the GeneralizedTime 99991231235959Z
        $notAfter = X509::load("$cert")['tbsCertificate']['validity']['notAfter'];
        $this->assertSame('generalTime', $notAfter->index);
        $this->assertSame('180f' . bin2hex('99991231235959Z'), bin2hex($notAfter->getEncoded()));
    }

    public function testToArrayConvertsThePublicKey(): void
    {
        $x509 = X509::load(file_get_contents(__DIR__ . '/google.crt'));
        $publicKey = $x509->toArray(true)['tbsCertificate']['subjectPublicKeyInfo'];
        $this->assertSame((string) $x509->getPublicKey(), $publicKey);
    }

    public function testManyWildcards(): void
    {
        // names with lots of *'s used to become regexes that backtracked so much that PCRE gave up, which made
        // checking lots of them slow. they aren't valid names so they don't match anything now
        $key = EC::createKey('Ed25519');
        $x509 = new X509($key->getPublicKey());
        $x509->setDN('CN=test');
        $names = [];
        for ($i = 0; $i < 1000; $i++) {
            $names[] = ['dNSName' => str_repeat('*a', 30) . '*.example.org'];
        }
        $x509->setExtension('id-ce-subjectAltName', $names);
        $key->sign($x509);
        $x509 = X509::load("$x509");

        $start = microtime(true);
        $this->assertFalse($x509->validateURL('https://' . str_repeat('a', 60) . '.example.org/'));
        $this->assertLessThan(1, microtime(true) - $start);
    }

    #[DataProvider('wildcardProvider')]
    public function testWildcardMatching(string $name, string $host, bool $expected): void
    {
        // RFC 9525 section 6.3: only one wildcard, as the entire left-most label, matching exactly one label
        $key = EC::createKey('Ed25519');
        $x509 = new X509($key->getPublicKey());
        $x509->setDN('CN=test');
        $x509->setExtension('id-ce-subjectAltName', [['dNSName' => $name]]);
        $key->sign($x509);
        $x509 = X509::load("$x509");
        $this->assertSame($expected, $x509->validateURL('https://' . $host . '/'));
    }

    /**
     * @return list<array{string, string, bool}>
     */
    public static function wildcardProvider(): array
    {
        return [
            ['*.example.com', 'www.example.com', true],
            ['*.example.com', 'WWW.Example.COM', true],
            ['*.Example.com', 'www.example.com', true],
            ['www.example.com', 'WWW.EXAMPLE.COM', true],
            ['*.example.com', 'example.com', false],
            ['*.example.com', 'a.b.example.com', false],
            ['*.example.com', 'www.example.org', false],
            ['f*.example.com', 'foo.example.com', false],
            ['*o.example.com', 'foo.example.com', false],
            ['www.*.example.com', 'www.foo.example.com', false],
            ['*.*.example.com', 'a.b.example.com', false],
            ['**.example.com', 'www.example.com', false],
            ['*', 'localhost', false],
            ['*.', 'a.', false],
            ['*.com', 'example.com', false],
            ['*.com.', 'example.com.', false],
            ['*.example.com.', 'www.example.com', true],
            ['www.example.com', 'www.example.com.', true],
            ['*.example', 'www.example', false],
            ['*.0.0.1', '127.0.0.1', false],
            ['127.0.0.1', '127.0.0.1', false],
        ];
    }

    public function testValidateURLCommonName(): void
    {
        $key = EC::createKey('Ed25519');
        $create = static function (string $dn) use ($key): X509 {
            $x509 = new X509($key->getPublicKey());
            $x509->setDN($dn);
            $key->sign($x509);
            return X509::load("$x509");
        };

        // with more than one CN the last one, the most specific, is used
        $x509 = $create('CN=evil.example, CN=good.example');
        $this->assertTrue($x509->validateURL('https://good.example/'));
        $this->assertFalse($x509->validateURL('https://evil.example/'));

        // IP addresses have to be in the subjectAltName
        $this->assertFalse($create('CN=127.0.0.1')->validateURL('https://127.0.0.1/'));
    }

    public function testValidateURLWithIPAddresses(): void
    {
        // the subjectAltName has iPAddresses of 204.152.200.250 and 2001:470:f309:9::3. neither used to be
        // matched against since the check for whether or not the URL had an IP address in it never matched anything
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIIEcTCCAlmgAwIBAgIBDjANBgkqhkiG9w0BAQsFADAfMR0wGwYDVQQDDBQuU2Vj
dXJlIElzc3VpbmcgQ0EgMTAeFw0xNjAxMjUyMzIwMjZaFw0yMTAxMjYyMzIwMjZa
MBoxGDAWBgNVBAMMDzIwNC4xNTIuMjAwLjI1MDCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBAM9lMPiYQ26L5qXR1rlUXM0Z3DeRhDsJ/9NadLFJnvxKCV5L
M9rlrThpK6V5VbgPgEwKVLXGtJoGSEUkLd4roJ25ZTH08GcYszWyp8nLPQRovYnN
+aeE1aefnHcpt524f0Es9NFXh0uwRWV3ZCWSwN+mo9Qo6507KZq+q34if7/q9+De
O5RJumVQWc9OCjCt6pQBnBua9oCAca+SIHftOdgWXqVw+Xvl6/dLeF70jJD43P00
+bdAnGDgBdgO+p+K+XrOCaCWMcCsRX5xiK4hUG54UM5ayBST+McyfjsKxpO2djPg
FlSL0RLg+Nj8WehANUUuaNU874Pp3FV5GTI0ZbUCAwEAAaOBvDCBuTAMBgNVHRMB
Af8EAjAAMAsGA1UdDwQEAwIF4DATBgNVHSUEDDAKBggrBgEFBQcDATAhBgNVHREE
GjAYhwTMmMj6hxAgAQRw8wkACQAAAAAAAAADMEMGA1UdHwQ8MDowOKA2oDSGMmh0
dHA6Ly9jcmwuc2VjdXJlb2JzY3VyZS5jb20vP2FjdGlvbj1jcmwmY2E9aXNzdWUx
MB8GA1UdIwQYMBaAFOJWVCX4poZSBzemgihf9dAhFNHJMA0GCSqGSIb3DQEBCwUA
A4ICAQAce9whx4InRtzk1to6oeRxTCbeNDjNFuTkotphSws4hDoaz3nyFLSYyMT4
aKFnNP9AmMS5nEXphtP4HP9wAluTcAFMuip0rDJjiRA/khIE27KurO6cg1faFWHl
6lh6xnEf9UFZZzTLsXt2miBiMb8olgPrBuVFWjPZ/ConesJRZRFqMd5mfntXC+2V
zRcXdtwp9h/Am/WuvjsG/gBAPdeRNKffCokIcgfvffd2oklSDD0T9baG2MTgaxnX
oG6e5saWjoN8bLWuCJpvjA7aErXQwXUyXx1nrTWQ1TCR2N+M62X7e07jZLKSAECP
v6SqZ9/LDmCacVQbfg4wDC/gbpjDSKaD5fkusH6leXleWQ7X8Z03LsKvVq43a71z
jO61kkiFAh3CegWsY+TSYjZxDq58xGMiE7y/fK+SHQXDLyY7HU4eky2l3DSy8bXQ
p64vTJ/OmAcXVNUASfBCNw0kpxuFjlxers/+6zheowB1RIKo0xvSRC4cEDRl/jFA
b7WUT/MIe6B1r0v1gxHnFG2bFI/MhTT9V+tICOLo7+69z4jf/OFkzjYvqq2QWPgc
sE3f2TNnmKFRJx67bEMoaaWLIR94Yuq/TWB6dTiWwk9meZkGG3OjQg/YbO6vl/Am
NDEuGt30Vl2de7G1glnhaceB6Q9KfH7p2gAwNP9JMTtx3PtEcA==
-----END CERTIFICATE-----');

        $this->assertTrue($x509->validateURL('https://204.152.200.250/'));
        $this->assertTrue($x509->validateURL('https://[2001:470:f309:9::3]/'));
        $this->assertTrue($x509->validateURL('https://[2001:470:F309:9:0:0:0:3]:443/'));
        $this->assertFalse($x509->validateURL('https://204.152.200.251/'));
        $this->assertFalse($x509->validateURL('https://32.1.4.112/'));
        $this->assertFalse($x509->validateURL('https://[::ffff:204.152.200.250]/'));
        $this->assertFalse($x509->validateURL('https://www.example.com/'));
    }

    public function testOrganizationIdentifierShortName(): void
    {
        $x509 = new X509();
        $x509->addDNProp('organizationIdentifier', 'VATDE-123456789');
        $this->assertSame('VATDE-123456789', (string) $x509->getDNProps('id-at-organizationIdentifier')[0]);
    }

    public function testLoadLongDashes(): void
    {
        // ASN1::extractBER() used to take quadratic time with this on PHP < 7.2 or without PCRE's JIT
        $start = microtime(true);
        try {
            X509::load(str_repeat('-', 512 * 1024) . 'x');
            $this->fail('UnexpectedValueException should have been thrown');
        } catch (UnexpectedValueException) {
        }
        $this->assertLessThan(3, microtime(true) - $start);
    }

    public function testResetOrReplaceElementDN(): void
    {
        $obj = new X509();
        $obj->setSubjectDN(new Element("\x30\x00"));
        $obj->resetSubjectDN();
        $this->assertSame('', $obj->getSubjectDN());

        $obj = new X509();
        $obj->setSubjectDN(new Element("\x30\x00"));
        $obj->setSubjectDN(['commonName' => 'phpseclib']);
        $this->assertSame('CN = phpseclib', $obj->getSubjectDN());
    }

    public function testReadOrModifyElementDN(): void
    {
        // CN=raw-element
        $name = new Element("\x30\x16\x31\x14\x30\x12\x06\x03\x55\x04\x03\x0c\x0braw-element");

        $obj = new X509();
        $obj->setSubjectDN($name);
        $this->assertSame('CN = raw-element', $obj->getSubjectDN());
        $this->assertTrue($obj->hasSubjectDNProp('id-at-commonName'));

        $obj = new X509();
        $obj->setSubjectDN($name);
        $obj->addSubjectDNProp('id-at-organizationName', 'phpseclib');
        $this->assertSame('CN = raw-element, O = phpseclib', $obj->getSubjectDN());
    }

    public function testLoadX509DERThatHoldsPEM(): void
    {
        $pem = '-----BEGIN CERTIFICATE-----
MIICADCCAWmgAwIBAgIUJXQulcz5xkTam8UGC/yn6iVaiWwwDQYJKoZIhvcNAQEF
BQAwHDEaMBgGA1UECgwRcGhwc2VjbGliIGRlbW8gQ0EwHhcNMTgwMTIxMTc0NzM0
WhcNMTkwMTIxMTc0NzM0WjAcMRowGAYDVQQKDBFwaHBzZWNsaWIgZGVtbyBDQTCB
nzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAqSrTRQXbUXfHhXKuy+0cb5HnlBXH
OEA2OqywyVKTxqdai/S+6ZfqytC+ukxkrPsGUzOGsAz9ne+R2Rtv/Szl+V8uKAG+
2ktj4iw0JlWvNbdbAONm7N1AcWpPcOI3I+tt4HrAxunTdbBaalavf2eCTpzybtT1
88HLo97eyeUCxUsCAwEAAaM/MD0wCwYDVR0PBAQDAgEGMA8GA1UdEwEB/wQFMAMB
Af8wHQYDVR0OBBYEFCS1BJ12nN8ObQWE4OgOOSH9DxTRMA0GCSqGSIb3DQEBBQUA
A4GBAHkSnlJnlkwDEUcENKWFZpfNgZu9HUvEuLDVOnhvsdd2MDr8EbVbgMHYNWnV
+ZOS/dqbuCd9Vd27JsBC2YHklaq9/V5zMbrEBiMLo5P5WL9qrz0qbmK/aruP+VX7
cKVMm1WnOQd4aQgCvzv2r7/gsdX++496vRpBMTfwa1qLBjG6
-----END CERTIFICATE-----';
        // extractBER() used to find the PEM inside this DER and BER and load its certificate
        $der = "\x30\x82" . pack('n', strlen($pem) + 5) . "\x04\x82" . pack('n', strlen($pem) + 1) . "\n" . $pem;
        $ber = "\x30\x80\x04\x82" . pack('n', strlen($pem) + 1) . "\n" . $pem . "\0\0";

        $this->assertSame('O = phpseclib demo CA', X509::load($pem)->getSubjectDN(X509::DN_STRING));
        foreach ([$der, "$der\n", $ber] as $str) {
            try {
                X509::load($str)->getSubjectDN(X509::DN_STRING);
                $this->fail('Failed asserting that the certificate inside the DER was not loaded');
            } catch (UnexpectedValueException) {
            }
        }
    }

    public function testMultiValuedRDN(): void
    {
        $dn = static fn (string $o): array => ['rdnSequence' => [
            [
                ['type' => 'id-at-commonName', 'value' => new UTF8String('alice')],
                ['type' => 'id-at-organizationName', 'value' => new UTF8String($o)],
            ],
            [['type' => 'id-at-organizationName', 'value' => new UTF8String('Example')]],
        ]];

        $admins = new X509();
        $admins->setSubjectDN($dn('Admins'));
        $users = new X509();
        $users->setSubjectDN($dn('Users'));

        // every attribute of an RDN is included and not just the first
        $this->assertSame('CN = alice + O = Admins, O = Example', $admins->getSubjectDN(X509::DN_STRING));
        $this->assertSame('CN = alice + O = Users, O = Example', $users->getSubjectDN(X509::DN_STRING));
        $this->assertSame(['CN' => 'alice', 'O' => ['Admins', 'Example']], $admins->getSubjectDN(X509::DN_OPENSSL));
        $this->assertSame(['Admins', 'Example'], array_map(strval(...), $admins->getSubjectDNProps('O')));

        // removing an attribute leaves the other attributes of its RDN alone
        $admins->removeSubjectDNProps('CN');
        $this->assertFalse($admins->hasSubjectDNProp('CN'));
        $this->assertSame('O = Admins, O = Example', $admins->getSubjectDN(X509::DN_STRING));
        $users->removeSubjectDNProps('O');
        $this->assertSame('CN = alice', $users->getSubjectDN(X509::DN_STRING));
        $reloaded = new X509();
        $reloaded->setSubjectDN(new Element($users->getSubjectDN(X509::DN_ASN1)));
        $this->assertSame('CN = alice', $reloaded->getSubjectDN(X509::DN_STRING));

        $x509 = new X509();
        $x509->setSubjectDN(['O' => 'a+b']);
        $this->assertSame('O = "a+b"', $x509->getSubjectDN(X509::DN_STRING));
    }

    public function testExtnValueReplacement(): void
    {
        $x509 = X509::load(file_get_contents(__DIR__ . '/vmc-ebay.pem'));
        $original = $x509->toString(['binary' => true]);
        $extnValue = $x509['tbsCertificate']['extensions'][8]['extnValue'];

        // extnValue is an OCTET STRING with the DER encoding of id-pe-logotype's value in it
        $x509['tbsCertificate']['extensions'][8]['extnValue'] = new OctetString($extnValue->getEncoded());
        $this->assertSame($original, $x509->toString(['binary' => true]));

        // an Element is that DER encoding, the same as what load() gives for an extension that it can't decode
        $x509['tbsCertificate']['extensions'][8]['extnValue'] = new Element($extnValue->getEncoded());
        $this->assertSame($original, $x509->toString(['binary' => true]));
    }

    public function testUnmappedExtensionIsReencoded(): void
    {
        // the CT Precertificate SCTs extension of vmc-ebay.pem with an OID that phpseclib has no mapping for
        $der = X509::load(file_get_contents(__DIR__ . '/vmc-ebay.pem'))->toString(['binary' => true]);
        $der = str_replace(ASN1::encodeOID('1.3.6.1.4.1.11129.2.4.2'), ASN1::encodeOID('1.3.6.1.4.1.11129.2.4.25'), $der);
        $x509 = X509::load($der);
        $extnValue = $x509['tbsCertificate']['extensions'][9]['extnValue'];
        $this->assertInstanceOf(Element::class, $extnValue);

        $x509['tbsCertificate']['extensions'][9]['critical'] = true;
        $x509 = X509::load($x509->toString(['binary' => true]));
        $this->assertSame($extnValue->value, $x509['tbsCertificate']['extensions'][9]['extnValue']->value);
    }

    public function testElementExtnValueCanBeEncodedMoreThanOnce(): void
    {
        // one that phpseclib has no mapping for and one that it maps to ANY
        foreach (['1.3.6.1.4.1.99999.1', '1.3.6.1.4.1.311.21.1'] as $oid) {
            $key = EC::createKey('Ed25519');
            $cert = new X509($key->getPublicKey());
            $cert->setDN('CN=Root');
            $cert->setExtension($oid, new Element("\x02\x01\x05"));
            $a = "$cert";
            $this->assertSame($a, "$cert");

            $key->sign($cert);
            $cert = X509::load("$cert");
            $extnValue = $cert->getExtension($oid)['extnValue'];
            $this->assertSame("\x02\x01\x05", $extnValue instanceof Element ? $extnValue->value : $extnValue->getEncoded());
        }
    }

    public function testOctetStringExtnValueOfUnmappedExtension(): void
    {
        $key = EC::createKey('Ed25519');
        $cert = new X509($key->getPublicKey());
        $cert->setDN('CN=Root');
        $cert->setExtension('1.3.6.1.4.1.99999.1', new OctetString("\x02\x01\x05"), true);
        $key->sign($cert);
        $cert = X509::load("$cert");

        $ext = $cert->getExtension('1.3.6.1.4.1.99999.1');
        $this->assertNotNull($ext);
        $this->assertInstanceOf(Element::class, $ext['extnValue']);
        $this->assertSame("\x02\x01\x05", $ext['extnValue']->value);
        $this->assertTrue($ext['critical']);
    }
}
