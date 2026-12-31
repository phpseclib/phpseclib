<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2017-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\File\X509;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\RSA;
use phpseclib4\File\CRL;
use phpseclib4\File\X509;
use phpseclib4\File\ASN1\Element;
use phpseclib4\File\ASN1\Types\OctetString;
use phpseclib4\Math\BigInteger;
use phpseclib4\Tests\PhpseclibTestCase;

use function file_get_contents;

final class CRLTest extends PhpseclibTestCase
{
    public function testLoadCRL(): void
    {
        $test = file_get_contents(__DIR__ . '/crl.bin');

        $crl = CRL::load($test);
        $this->assertSame(103, $crl->numRevoked());
        $reason = $crl->getRevokedExtension(new BigInteger('9048354325167497831898969642461237543'), 'id-ce-cRLReasons')['extnValue'];
        $this->assertEquals('unspecified', $reason);
    }

    public function testHasDNProp(): void
    {
        $crl = new CRL();

        $this->assertFalse($crl->hasDNProp('commonName'));

        $crl->setDN([
            'rdnSequence' => [[
                ['type' => 'id-at-commonName', 'value' => 'phpseclib CA'],
            ]],
        ]);

        $this->assertTrue($crl->hasDNProp('commonName'));
    }

    public function testCreateCRL(): void
    {
        // create private key / x.509 cert for signing
        $CAPrivKey = RSA::createKey(1024);
        $CAPubKey = $CAPrivKey->getPublicKey();

        $CA = new X509($CAPubKey);
        $CA->addDNProp('id-at-organizationName', 'phpseclib CA cert');
        $CA->makeCA();
        $CAPrivKey->sign($CA);

        $crl = new CRL();
        $crl->revoke(new BigInteger('zzz', 256), date: '+1 year');
        $crl->setDN($CA->getDN());
        $keyID = $CA->getExtension('id-ce-subjectKeyIdentifier')['extnValue'];
        $this->assertInstanceOf(OctetString::class, $keyID);
        $crl->setAuthorityKeyIdentifier($keyID);
        $CAPrivKey->sign($crl);

        X509::addCA("$CA");
        $crl = CRL::load("$crl");

        $this->assertArrayHasKey('parameters', $crl->toArray()['signatureAlgorithm']);
        $this->assertTrue($crl->validateSignature());
        X509::clearCAStore();
    }

    public function testCopySigningX509AttributesWithUndecodableKeyIdentifier(): void
    {
        $key = EC::createKey('Ed25519');
        $ca = new X509($key->getPublicKey());
        $ca->setDN('O=phpseclib CA');
        $ca->setExtension('id-ce-subjectKeyIdentifier', new Element("\x05\x00"));
        $key->sign($ca);

        $crl = new CRL();
        $crl->copySigningX509Attributes($ca);
        $this->assertSame('O = phpseclib CA', $crl->getIssuerDN());
        $this->assertFalse($crl->hasExtension('id-ce-authorityKeyIdentifier'));
    }

    public function testPSSSigWithPKCS1Cert(): void
    {
        $ca = X509::load('-----BEGIN CERTIFICATE-----
MIICADCCAWmgAwIBAgIUH+4+TBK2Iq+xTOuixlxSuMbPXPkwDQYJKoZIhvcNAQEL
BQAwHDEaMBgGA1UECgwRcGhwc2VjbGliIENBIGNlcnQwHhcNMjIwOTIzMjIyNTE3
WhcNMjMwOTIzMjIyNTE3WjAcMRowGAYDVQQKDBFwaHBzZWNsaWIgQ0EgY2VydDCB
nzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAxugfdcHvQmI+1yXG6gAWZIzNu9DF
DLW425OxnYItztzAadZUBX0hmlv2r08Zc8cz0jvkgqu1fbWbKnPlm6RT2MQyTasF
oNcsqPboVUPS/i2aT4AY0KYbD0lD+xj1+8ZnvMvUUXngOB0t2nOE+P4oksImB3hu
LUeDOHayGYbUtTcCAwEAAaM/MD0wCwYDVR0PBAQDAgEGMA8GA1UdEwEB/wQFMAMB
Af8wHQYDVR0OBBYEFHMLbQFPm/meQfDSApMLorFe6reZMA0GCSqGSIb3DQEBCwUA
A4GBACQPK28znZ0+OgOS3vLoFvulom5nHhjtQFY/eunA55ZeyaaHXP2mw0GD9r0m
Hhx6hB0t2yoX8C2TdgaAgkLhfDbv3clqrSxFDk9PQ4fojvdUdeWn4/X6guhxON+6
Sf6AuHojwnMy6vC++ADABcqhsHwOOqB+nbRvCc+xXg1bmxtY
-----END CERTIFICATE-----');
        X509::addCA("$ca");
        $crl = CRL::load('-----BEGIN X509 CRL-----
MIIBVDCBiTBCBgkqhkiG9w0BAQowNaANMAsGCWCGSAFlAwQCAaEaMBgGCSqGSIb3
DQEBCDALBglghkgBZQMEAgGiAwIBIKMDAgEBMBwxGjAYBgNVBAoMEXBocHNlY2xp
YiBDQSBjZXJ0Fw0yMjA5MjMyMjI1MTdaMBYwFAIDenp6Fw0yMzA5MjMyMjI1MTda
MEIGCSqGSIb3DQEBCjA1oA0wCwYJYIZIAWUDBAIBoRowGAYJKoZIhvcNAQEIMAsG
CWCGSAFlAwQCAaIDAgEgowMCAQEDgYEAZcN+8iKHAZiARPlx3rj1NpRoanrljSsH
F5C4wjjz936D0o3lLgSGwfDLKOBI8wu5BVYQMnBVtpI6be+QcTjrFbsbuB9IonG9
uY1UHwoR+HohPes2wPUOV931ds6TufSxxcGgvwdaMacBfj/AD6M2ylxtqXY4EtVc
xbyT0osik+w=
-----END X509 CRL-----');
        $this->assertTrue($crl->validateSignature());
        X509::clearCAStore();
    }

    public function testResetOrReplaceElementDN(): void
    {
        $obj = new CRL();
        $obj->setIssuerDN(new Element("\x30\x00"));
        $obj->resetIssuerDN();
        $this->assertSame('', $obj->getIssuerDN());

        $obj = new CRL();
        $obj->setIssuerDN(new Element("\x30\x00"));
        $obj->setIssuerDN(['commonName' => 'phpseclib']);
        $this->assertSame('CN = phpseclib', $obj->getIssuerDN());
    }

    public function testReadOrModifyElementDN(): void
    {
        // CN=raw-element
        $name = new Element("\x30\x16\x31\x14\x30\x12\x06\x03\x55\x04\x03\x0c\x0braw-element");

        $obj = new CRL();
        $obj->setIssuerDN($name);
        $this->assertSame('CN = raw-element', $obj->getIssuerDN());
        $this->assertTrue($obj->hasIssuerDNProp('id-at-commonName'));
    }

    public function testHasExtension(): void
    {
        $crl = new CRL();
        $crl->setExtension('id-ce-cRLNumber', new BigInteger(1));
        $this->assertTrue($crl->hasExtension('id-ce-cRLNumber'));
        $this->assertFalse($crl->hasExtension('id-ce-deltaCRLIndicator'));

        $crl = CRL::load(file_get_contents(__DIR__ . '/crl.bin'));
        $this->assertTrue($crl->hasExtension('id-ce-cRLNumber'));
        $this->assertFalse($crl->hasExtension('id-ce-deltaCRLIndicator'));
    }

    /**
     * @return array<string, array{CRL}>
     */
    public static function newAndLoadedCRLs(): array
    {
        $crl = new CRL();
        $crl->revoke(new BigInteger(1));
        $crl->revoke(new BigInteger(2));
        $crl->revoke(new BigInteger(3));

        return [
            'new' => [$crl],
            'loaded' => [CRL::load("$crl")],
        ];
    }

    #[DataProvider('newAndLoadedCRLs')]
    public function testUnrevoke(CRL $crl): void
    {
        $this->assertTrue($crl->unrevoke(new BigInteger(2)));
        $this->assertFalse($crl->unrevoke(new BigInteger(2)));
        $this->assertSame(2, $crl->numRevoked());
        $this->assertTrue($crl->isRevoked(new BigInteger(3)));
        $this->assertTrue($crl->isRevoked(new BigInteger(1)));

        $crl = CRL::load("$crl");
        $this->assertSame(2, $crl->numRevoked());
        $this->assertFalse($crl->isRevoked(new BigInteger(2)));
        $this->assertTrue($crl->isRevoked(new BigInteger(3)));
    }

    #[DataProvider('newAndLoadedCRLs')]
    public function testUnrevokeAll(CRL $crl): void
    {
        $crl->unrevoke(new BigInteger(1));
        $crl->unrevoke(new BigInteger(2));
        $crl->unrevoke(new BigInteger(3));

        $this->assertSame(0, $crl->numRevoked());
        $this->assertArrayNotHasKey('revokedCertificates', CRL::load("$crl")->toArray()['tbsCertList']);
    }

    public function testGetRevokedByIndexOutOfRange(): void
    {
        $crl = new CRL();
        $crl->revoke(new BigInteger(1));

        $this->assertNull($crl->getRevokedByIndex(1));
        $this->assertSame(1, $crl->numRevoked());
        $this->assertSame(1, CRL::load("$crl")->numRevoked());
    }

    /**
     * @return array<string, array{CRL}>
     */
    public static function emptyCRLs(): array
    {
        $crl = new CRL();

        return [
            'new' => [$crl],
            'loaded' => [CRL::load("$crl")],
        ];
    }

    #[DataProvider('emptyCRLs')]
    public function testNoRevokedCertificates(CRL $crl): void
    {
        $encoded = $crl->toString(['binary' => true]);

        $this->assertSame(0, $crl->numRevoked());
        $this->assertFalse($crl->isRevoked(new BigInteger(1)));
        $this->assertSame([], $crl->getRevokedAsArray());
        $this->assertFalse($crl->unrevoke(new BigInteger(1)));
        $this->assertSame($encoded, $crl->toString(['binary' => true]));
    }

    public function testGetRevokedAsArray(): void
    {
        $crl = new CRL();
        $crl->revoke(new BigInteger(1), 'keyCompromise', '2025-12-01 12:00:00');

        $expected = ['01' => ['revocationDate' => '2025-12-01 12:00:00', 'reason' => 'keyCompromise']];
        $this->assertSame($expected, $crl->getRevokedAsArray());
        $this->assertSame($expected, CRL::load("$crl")->getRevokedAsArray());
    }

    public function testCriticalExtensions(): void
    {
        $caKey = EC::createKey('Ed25519');
        $ca = new X509($caKey->getPublicKey());
        $ca->setDN('CN=Root');
        $ca->makeCA();
        $caKey->sign($ca);
        X509::addCA("$ca");

        try {
            $crl = static function (?string $name, mixed $value, bool $entry = false) use ($ca, $caKey): CRL {
                $crl = new CRL();
                $crl->revoke(new BigInteger(5));
                $crl->setDN($ca->getDN());
                if (isset($name)) {
                    if ($entry) {
                        $crl->setRevokedExtension(new BigInteger(5), $name, $value, true);
                    } else {
                        $crl->setExtension($name, $value, true);
                    }
                }
                $caKey->sign($crl);
                return CRL::load("$crl");
            };

            $this->assertTrue($crl(null, null)->validateSignature());
            $this->assertTrue($crl('id-ce-cRLNumber', new BigInteger(1))->validateSignature());

            // a CRL that's limited to some certificates
            $limited = $crl('id-ce-issuingDistributionPoint', ['onlyContainsUserCerts' => true]);
            $this->assertSame(['id-ce-issuingDistributionPoint'], $limited->getUnhandledCriticalExtensions());
            $this->assertFalse($limited->validateSignature());
            CRL::addHandledCriticalExtension('id-ce-issuingDistributionPoint');
            $this->assertTrue($limited->validateSignature());
            CRL::removeHandledCriticalExtension('id-ce-issuingDistributionPoint');

            // an entry for a certificate issued by another CA
            $indirect = $crl('id-ce-certificateIssuer', [['dNSName' => 'example.com']], true);
            $this->assertSame(['id-ce-certificateIssuer'], $indirect->getUnhandledCriticalExtensions());
            $this->assertFalse($indirect->validateSignature());
        } finally {
            CRL::removeHandledCriticalExtension('id-ce-issuingDistributionPoint');
            X509::clearCAStore();
        }
    }

    public function testDuplicateExtensions(): void
    {
        $caKey = EC::createKey('Ed25519');
        $ca = new X509($caKey->getPublicKey());
        $ca->setDN('CN=Root');
        $ca->makeCA();
        $caKey->sign($ca);
        X509::addCA("$ca");

        try {
            $crl = new CRL();
            $crl->setDN($ca->getDN());
            $crl->setExtension('id-ce-cRLNumber', new BigInteger(1));
            $crl['tbsCertList']['crlExtensions'][] = ['extnId' => 'id-ce-cRLNumber', 'critical' => false, 'extnValue' => new BigInteger(2)];
            $caKey->sign($crl);
            $this->assertFalse(CRL::load("$crl")->validateSignature());
        } finally {
            X509::clearCAStore();
        }
    }

    public function testChangeEntryOfLoadedCRL(): void
    {
        $key = EC::createKey('Ed25519');
        $ca = new X509($key->getPublicKey());
        $ca->setDN('CN=Root');
        $key->sign($ca);

        $crl = new CRL();
        $crl->setDN($ca->getDN());
        foreach ([4, 5, 6] as $serial) {
            $crl->revoke(new BigInteger($serial));
        }
        $key->sign($crl);

        // looking an entry up mustn't throw away the changes to one
        $crl = CRL::load("$crl");
        $sn = new BigInteger(5);
        $crl->setRevokedExtension($sn, 'id-ce-cRLReasons', 'keyCompromise');
        $this->assertTrue($crl->isRevoked($sn));
        $crl->setRevokedExtension($sn, 'id-ce-invalidityDate', '2026-01-01 00:00:00 UTC');
        $key->sign($crl);

        $crl = CRL::load("$crl");
        $this->assertSame('keyCompromise', (string) $crl->getRevokedExtension($sn, 'id-ce-cRLReasons')['extnValue']);
        $this->assertNotNull($crl->getRevokedExtension($sn, 'id-ce-invalidityDate'));
    }
}
