<?php

/**
 * Pure-PHP CMS Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode CMS files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File;

use phpseclib4\Exception\{UnexpectedValueException, UnsupportedValueException};
use phpseclib4\File\ASN1\Constructed;
use phpseclib4\File\ASN1\Types\{BaseType, Choice, Integer};
use phpseclib4\File\CMS\{CompressedData, DigestedData, EncryptedData, SignedData};

use function count;
use function substr;

/**
 * Pure-PHP CMS Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class CMS
{
    public const ISSUER_AND_DN = 1;
    public const KEY_ID = 2;
    public static bool $binary = false;

    public static function load(string $cms, int $mode = ASN1::FORMAT_AUTO_DETECT): SignedData|CompressedData|EncryptedData|DigestedData
    {
        ASN1::loadOIDs('CMS');

        if ($mode !== ASN1::FORMAT_DER) {
            $newcms = ASN1::extractBER($cms);
            if ($mode === ASN1::FORMAT_PEM && $cms == $newcms) {
                throw new UnexpectedValueException('Unable to decode PEM');
            }
            $cms = $newcms;
        }

        $pos = 0;
        $result = ASN1::decodeTag($cms, $pos);
        switch (true) {
            case !$result['constructed']:
            case $result['tag'] !== ASN1::TYPE_SEQUENCE:
            case $result['class'] !== ASN1::CLASS_UNIVERSAL:
                throw new UnexpectedValueException('Invalid tag found (expected a universal SEQUENCE tag; found ' . ASN1::convertTypeConstantToString($result['tag']) . ')');
        }
        ASN1::decodeLength($cms, $pos);
        $result = ASN1::decodeTag($cms, $pos);
        switch (true) {
            case $result['constructed']:
            case $result['tag'] !== ASN1::TYPE_OBJECT_IDENTIFIER:
            case $result['class'] !== ASN1::CLASS_UNIVERSAL:
                throw new UnexpectedValueException('Invalid tag found (expected a universal OID tag; found ' . ASN1::convertTypeConstantToString($result['tag']) . ')');
        }
        $length = ASN1::decodeLength($cms, $pos);
        $oid = substr($cms, $pos, $length);
        $contentType = (string) ASN1::decodeOID($oid);
        switch ($contentType) {
            case 'id-signedData':
                return SignedData::load($cms);
            case 'id-ct-compressedData':
                return CompressedData::load($cms);
            case 'id-envelopedData':
            case 'id-encryptedData':
                return EncryptedData::load($cms);
            case 'id-digestedData':
                ASN1::loadOIDs('Hashes');
                return DigestedData::load($cms);
        }
        throw new UnsupportedValueException("$contentType is not a supported OID");
    }

    /**
     * @return array{
     *     issuerAndSerialNumber: array{issuer: Choice, serialNumber: Integer},
     * }|array{
     *     subjectKeyIdentifier: BaseType|ASN1\Element,
     * }
     */
    public static function createSIDRID(X509 $x509, int $type): array
    {
        switch ($type) {
            case CMS::ISSUER_AND_DN:
                return ['issuerAndSerialNumber' =>
                    [
                        'issuer' => $x509['tbsCertificate']['issuer'],
                        'serialNumber' => $x509['tbsCertificate']['serialNumber'],
                    ]
                ];
            case CMS::KEY_ID:
                $keyID = $x509->getExtension('id-ce-subjectKeyIdentifier');
                if (!isset($keyID)) {
                    throw new UnexpectedValueException('id-ce-subjectKeyIdentifier is not present');
                }
                return ['subjectKeyIdentifier' => $keyID['extnValue']];
            default:
                throw new UnexpectedValueException('$type should be either CMS::ISSUER_AND_DN or CMS::KEY_ID');
        }
    }

    // this NEEDS to be public so that Constructed.php can call it
    public static function mapInCerts(Constructed $certs): void
    {
        ASN1::disableCacheInvalidation();
        try {
            for ($i = 0; $i < count($certs); $i++) {
                if ($certs[$i]->index != 'certificate') {
                    continue;
                }
                $cert = X509::load((string) $certs[$i]->getEncoded(), ASN1::FORMAT_DER);
                $cert->setParent($certs[$i]);
                $certs[$i]['certificate'] = $cert;
            }
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    public static function mapInCRLs(Constructed $crls): void
    {
        ASN1::disableCacheInvalidation();
        try {
            for ($i = 0; $i < count($crls); $i++) {
                if (!isset($crls[$i]['crl'])) {
                    continue;
                }
                $crl = CRL::load((string) $crls[$i]->getEncoded(), ASN1::FORMAT_DER);
                $crl->setParent($crls);
                $crls[$i] = $crl;
            }
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    /**
     * Enable binary output (DER)
     */
    public static function enableBinaryOutput(): void
    {
        self::$binary = true;
    }

    /**
     * Disable binary output (ie. enable PEM)
     */
    public static function disableBinaryOutput(): void
    {
        self::$binary = false;
    }
}
