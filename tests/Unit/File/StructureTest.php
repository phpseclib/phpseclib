<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\File;

use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\EC;
use phpseclib4\File\{ASN1, CMS, CRL, CSR, PFX, SPKAC, X509};
use phpseclib4\File\ASN1\Maps;
use phpseclib4\File\Common\Structure;
use phpseclib4\Tests\PhpseclibTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

use function array_keys;
use function chr;
use function count;
use function iterator_to_array;
use function print_r;

final class StructureTest extends PhpseclibTestCase
{
    private static function createX509(PrivateKey $private): X509
    {
        $x509 = new X509($private->getPublicKey());
        $x509->setDN('CN=phpseclib');
        $x509->setExtension('id-ce-keyUsage', ['digitalSignature', 'keyAgreement']);
        $private->sign($x509);
        return $x509;
    }

    private static function createSignedData(PrivateKey $private): CMS\SignedData
    {
        $cms = new CMS\SignedData('hello, world!');
        $signer = $cms->addSigner(self::createX509($private));
        $private->sign($signer);
        return $cms;
    }

    /**
     * @return array<string, array{\Closure(): Structure, string}>
     */
    public static function structures(): array
    {
        $key = EC::createKey('nistp256');
        $enveloped = static function () use ($key): CMS\EncryptedData {
            $cms = new CMS\EncryptedData('hello, world!');
            $cms->createNewRecipientFromX509(self::createX509($key));
            return $cms;
        };
        return [
            'X509' => [static fn (): X509 => self::createX509($key), 'tbsCertificate'],
            'CSR' => [static function () use ($key): CSR {
                $csr = new CSR($key->getPublicKey());
                $csr->setDN('CN=phpseclib');
                $key->sign($csr);
                return $csr;
            }, 'certificationRequestInfo'],
            'CRL' => [static function () use ($key): CRL {
                $crl = new CRL();
                $crl->setDN('CN=phpseclib');
                $key->sign($crl);
                return $crl;
            }, 'tbsCertList'],
            'SPKAC' => [static function () use ($key): SPKAC {
                $spkac = new SPKAC($key->getPublicKey());
                $spkac->setChallenge('challenge');
                $key->sign($spkac);
                return $spkac;
            }, 'publicKeyAndChallenge'],
            'PFX' => [static function () use ($key): PFX {
                $pfx = new PFX();
                $pfx->add($key);
                return $pfx;
            }, 'version'],
            'SignedData' => [static fn (): CMS\SignedData => self::createSignedData($key), 'contentType'],
            'Signer' => [static fn (): CMS\SignedData\Signer => self::createSignedData($key)->getSigners()[0], 'version'],
            'EncryptedData' => [static fn (): CMS\EncryptedData => new CMS\EncryptedData('hello, world!'), 'contentType'],
            'EnvelopedData' => [$enveloped, 'contentType'],
            'Recipient' => [static fn (): CMS\EnvelopedData\KeyAgreeRecipient => $enveloped()['content']['recipientInfos'][0]['kari'], 'version'],
            'EncryptedKey' => [static fn (): CMS\EnvelopedData\KeyAgreeRecipient\EncryptedKey => $enveloped()['content']['recipientInfos'][0]['kari']->getEncryptedKeys()[0], 'rid'],
            'DigestedData' => [static fn (): CMS\DigestedData => new CMS\DigestedData('hello, world!'), 'contentType'],
            'CompressedData' => [static fn (): CMS\CompressedData => new CMS\CompressedData('hello, world!'), 'contentType'],
        ];
    }

    /**
     * @param \Closure(): Structure $create
     */
    #[DataProvider('structures')]
    public function testSharedMethods(\Closure $create, string $firstKey): void
    {
        $this->assertSame($firstKey, $create()->firstKey());
        $this->assertSame(ASN1::TYPE_SEQUENCE, $create()->getTag());

        $structure = $create();
        $encoded = $structure->getEncoded();
        $this->assertSame(chr(ASN1::TYPE_SEQUENCE | 0x20), $encoded[0]);
        if (!$structure instanceof PFX) { // the salt changes each time
            $this->assertSame($structure->toString(['binary' => true]), $encoded);
        }
        $this->assertSame($firstKey, $structure->firstKey());
        $this->assertSame(ASN1::TYPE_SEQUENCE, $structure->getTag());
        $this->assertCount(count($structure->keys()), $structure);
        $this->assertSame($structure->keys(), array_keys(iterator_to_array($structure)));
        $this->assertSame($structure->keys(), array_keys($structure->toArray()));
    }

    /**
     * @param \Closure(): Structure $create
     */
    #[DataProvider('structures')]
    public function testForeachEnds(\Closure $create, string $firstKey): void
    {
        $structure = $create();
        $keys = [];
        foreach ($structure as $key => $value) {
            $keys[] = $key;
            if (count($keys) > 20) {
                break;
            }
        }
        $this->assertSame($firstKey, $keys[0]);
        $this->assertSame($structure->keys(), $keys);
    }

    public function testLoadedCMSKeepsEncoding(): void
    {
        foreach ([new CMS\DigestedData('hello, world!'), new CMS\CompressedData('hello, world!')] as $cms) {
            $encoded = $cms->toString(['binary' => true]);
            $cms = CMS::load($encoded);
            $this->assertTrue($cms->hasEncoded());
            $this->assertSame($encoded, $cms->getEncoded());

            // changes still need to invalidate the encoding
            $cms['content']['version'] = 'v3';
            $this->assertFalse($cms->hasEncoded());
            $this->assertSame('v3', (string) CMS::load($cms->getEncoded())['content']['version']);
        }
    }

    public function testHasEncodedAndGetTagAfterChange(): void
    {
        $x509 = X509::load((string) self::createX509(EC::createKey('nistp256')));
        $this->assertTrue($x509->hasEncoded());
        $x509['tbsCertificate']['serialNumber'] = new ASN1\Types\Integer(5);
        $this->assertFalse($x509->hasEncoded());
        $this->assertSame(ASN1::TYPE_SEQUENCE, $x509->getTag());
        $this->assertFalse($x509->hasEncoded());
        $this->assertSame('5', (string) $x509['tbsCertificate']['serialNumber']);
        $this->assertTrue($x509->hasEncoded());
    }

    public function testStructuresCanBeEncodedAsPartOfOthers(): void
    {
        $csr = new CSR(EC::createKey('nistp256')->getPublicKey());
        $csr->setDN('CN=phpseclib');
        EC::createKey('nistp256')->sign($csr);

        $map = ['type' => ASN1::TYPE_SEQUENCE, 'children' => ['csr' => Maps\CertificationRequest::MAP]];
        $encoded = ASN1::encodeDER(['csr' => $csr], $map);
        $this->assertStringEndsWith($csr->toString(['binary' => true]), $encoded);
    }

    /**
     * toArray() expands Signer objects but not certificates
     */
    public function testToArrayLeavesCertificatesAsObjects(): void
    {
        $cms = CMS::load(self::createSignedData(EC::createKey('nistp256'))->toString());
        $content = $cms->toArray()['content'];
        $this->assertInstanceOf(X509::class, $content['certificates'][0]['certificate']);
        $this->assertIsArray($content['signerInfos'][0]);

        $content = $cms->toArray(true)['content'];
        $this->assertStringStartsWith('-----BEGIN CERTIFICATE-----', $content['certificates'][0]['certificate']);
        $this->assertIsArray($content['signerInfos'][0]);
    }

    /**
     * print_r() shows certificates and CRLs as PEMs when they're inside of something else
     */
    public function testNestedCertificatesAndCRLsArentExpanded(): void
    {
        $key = EC::createKey('nistp256');
        $crl = new CRL();
        $crl->setDN('CN=phpseclib');
        $key->sign($crl);
        $cms = new CMS\SignedData('hello, world!');
        $cms->addCertificate(self::createX509($key));
        $cms->addCRL($crl);
        $cms = CMS::load($cms->toString());

        $output = print_r($cms, true);
        $this->assertStringContainsString('-----BEGIN CERTIFICATE-----', $output);
        $this->assertStringContainsString('-----BEGIN X509 CRL-----', $output);
        $this->assertStringNotContainsString('[tbsCertificate]', $output);
        $this->assertStringNotContainsString('[tbsCertList]', $output);

        // they're still expanded when they're what's being printed
        $this->assertStringContainsString('[tbsCertificate]', print_r($cms->getCertificates()[0], true));
        $this->assertStringContainsString('[tbsCertList]', print_r($crl, true));
    }
}
