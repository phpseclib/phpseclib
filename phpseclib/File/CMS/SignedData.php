<?php

/**
 * Pure-PHP CMS / SignedData Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode CMS / SignedData files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\CMS;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\Hash;
use phpseclib4\Exception\{BadMethodCallException, UnexpectedValueException, UnsupportedAlgorithmException};
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Types\{Choice, OID, OctetString};
use phpseclib4\File\{ASN1, CMS, CRL, X509};
use phpseclib4\File\CMS\SignedData\Signer;
use phpseclib4\File\Common\{Signable, Structure};
use phpseclib4\File\Common\Traits\{ASN1Signature, Extension};

use function array_column;
use function chunk_split;
use function count;
use function date_default_timezone_get;
use function fseek;
use function ftell;
use function in_array;
use function is_array;
use function is_resource;
use function is_string;
use function rewind;
use function stream_get_contents;

/**
 * Pure-PHP CMS / SignedData Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class SignedData extends Structure implements Signable
{
    use ASN1Signature;
    use Extension; // pretty much just for extensionMatch()

    private ?Signer $tempSigner = null;
    /**
     * @var resource|null
     */
    public $fp;

    /**
     * @param string|resource $data
     */
    public function __construct(mixed $data)
    {
        if (!is_string($data) && !is_resource($data)) {
            throw new UnexpectedValueException('$data must be a string or resource');
        }
        $this->constructed = [
            'contentType' => 'id-signedData',
            'content' => [
                'version' => 'v1',
                'digestAlgorithms' => [],
                'encapContentInfo' => [
                    'eContentType' => 'id-data',
                ],
                // these are optional, so they're left out. as empty arrays, they'd be encoded as empty sets:
                //'certificates' => [],
                //'crls' => [],
                'signerInfos' => []
            ]
        ];
        if (is_string($data)) {
            $this->constructed['content']['encapContentInfo']['eContent'] = $data;
        } else {
            $this->fp = $data;
        }
    }

    // CMS::load() takes care of the PEM / DER encoding toggling
    // if you want to load an array or Constructed as a SignedData instance you'll
    // need to call CMS\SignedData::load()
    /**
     * @param string|array<string, mixed>|Constructed $encoded
     */
    public static function load(string|array|Constructed $encoded): self
    {
        $r = new \ReflectionClass(self::class);
        $cms = $r->newInstanceWithoutConstructor();
        $cms->constructed = is_string($encoded) ? self::loadString($encoded) : $encoded;
        foreach ($cms['content']['signerInfos'] as $i => $signerInfo) {
            if (is_array($signerInfo)) {
                $cms['content']['signerInfos'][$i] = new Signer($signerInfo);
            }
            $signerInfo = &$cms['content']['signerInfos'][$i];
            $signerInfo->cms = $cms;
            $signerInfo->parent = $cms['content']['signerInfos'];
            $signerInfo->depth = $cms['content']['signerInfos']->depth + 1;
            $signerInfo->key = $i;
            $signerInfo->constructed->parent = $cms['content']['signerInfos'];
            $signerInfo->constructed->depth = $signerInfo->depth;
            $signerInfo->constructed->key = $i;
            unset($signerInfo);
        }
        return $cms;
    }

    private static function loadString(string $encoded): Constructed
    {
        $decoded = ASN1::decodeBER($encoded);
        $cms = ASN1::mapConstructed($decoded, Maps\ContentInfo::MAP);
        // content is [0] EXPLICIT ANY: only a constructed type comes back as its raw encoding
        $content = $cms['content'];
        if (!$content instanceof Element) {
            throw new UnexpectedValueException('The ContentInfo content should be a constructed type');
        }
        ASN1::disableCacheInvalidation();
        // cache invalidation is a global setting: turn it back on even when decoding fails
        try {
            $rules = [];
            $rules['certificates'] = self::mapInCerts(...);
            $rules['crls'] = self::mapInCRLs(...);
            $rules['signerInfos'] = self::mapInSigners(...);
            $rules['encapContentInfo'] = self::mapInEncapContentInfo(...);
            $decoded = ASN1::decodeBER($content->value);
            $content = ASN1::mapConstructed($decoded, Maps\SignedData::MAP, $rules);
            // the depth is set before anything is decoded because the depths of the children are based on it
            $content->depth = $cms->depth + 1;
            $cms['content'] = $content;
            $cms['content']->parent = $cms;
            $cms['content']->key = 'content';
        } finally {
            ASN1::enableCacheInvalidation();
        }
        return $cms;
    }

    protected function compile(): void
    {
        if (!$this->constructed instanceof Constructed) {
            $temp = self::load($this->toString(['binary' => true]));
            $this->constructed = $temp->constructed;
            return;
        }
        if ($this->constructed->hasEncoded()) {
            return;
        }
        $temp = self::load($this->toString(['binary' => true]))['content'];
        $content = &$this->constructed['content'];
        foreach ($temp as $key => $val) {
            if ($key == 'signerInfos') {
                continue;
            }
            $content[$key] = $val;
        }
        // copying the children over invalidated the cached encoding of the ContentInfo. encoding it again caches it
        // and is quick since the children all have cached encodings
        $this->toString(['binary' => true]);
    }

    public static function mapInEncapContentInfo(Constructed $eContent): void
    {
        ASN1::disableCacheInvalidation();
        try {
            if (self::extensionMatch('id-ct-TSTInfo', $eContent['eContentType'])) {
                $temp = ASN1::decodeBER((string) $eContent['eContent']);
                $temp = ASN1::map($temp, Maps\TSTInfo::MAP);
                if ($temp instanceof Constructed) {
                    $temp->depth = $eContent->depth + 1;
                }
                $eContent['eContent'] = $temp;
            }
        } finally {
            ASN1::enableCacheInvalidation();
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
                if ($crls[$i]->index != 'crl') {
                    continue;
                }
                $crl = CRL::load((string) $crls[$i]->getEncoded(), ASN1::FORMAT_DER);
                $crl->setParent($crls[$i]);
                $crls[$i]['crl'] = $crl;
            }
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    public static function mapInSigners(Constructed $signers): void
    {
        ASN1::disableCacheInvalidation();
        try {
            for ($i = 0; $i < count($signers); $i++) {
                $signers[$i] = Signer::load((string) $signers[$i]->getEncoded());
            }
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    /**
     * @param array{binary?: bool, ...} $options
     */
    public function toString(array $options = []): string
    {
        if ($this->constructed instanceof Constructed) {
            ASN1::encodeDER($this->constructed['content'], Maps\SignedData::MAP);
            $cms = ASN1::encodeDER($this->constructed, Maps\ContentInfo::MAP);
        } else {
            $temp = [
                'contentType' => $this->constructed['contentType'], // 99% of the time this'll be 'id-signedData'
                'content' => new Element(ASN1::encodeDER($this->constructed['content'], Maps\SignedData::MAP)),
            ];
            $cms = ASN1::encodeDER($temp, Maps\ContentInfo::MAP);
            $this->constructed = self::load($cms)->constructed;
        }

        if ($options['binary'] ?? CMS::$binary) {
            return $cms;
        }

        return "-----BEGIN CMS-----\r\n" . chunk_split(Strings::base64_encode($cms), 64) . '-----END CMS-----';
    }

    public function getSignableSection(): string
    {
        return $this->tempSigner->getSignableSection();
    }

    public function setSignature(string $signature): void
    {
        $this->tempSigner->setSignature($signature);
        unset($this->tempSigner);
    }

    /**
     * Identify signature algorithm from private key
     *
     * @throws UnsupportedAlgorithmException if the algorithm is unsupported
     */
    public function identifySignatureAlgorithm(#[\SensitiveParameter] PrivateKey $key): void
    {
        if (!isset($this->tempSigner)) {
            $x509 = new X509($key->getPublicKey());
            $x509->setExtension('id-ce-keyUsage', ['digitalSignature']);
            $key->sign($x509);
            $this->tempSigner = $this->addESSSigner($x509);
        }
        $this->tempSigner->identifySignatureAlgorithm($key);
    }

    public function copySigningX509Attributes(X509 $x509): void
    {
        $this->tempSigner = $this->addESSSigner($x509);
    }

    private function calculateVersion(): void
    {
        // based on https://www.rfc-editor.org/rfc/rfc5652#page-10
        $this->compile();
        $final = 1;
        foreach ($this->constructed['content']['certificates'] as $cert) {
            $temp = match ($cert->index) {
                'other' => 5,
                'v2AttrCert' => 4,
                'v1AttrCert' => 3,
                default => 1,
            };
            if ($temp > $final) {
                $final = $temp;
            }
        }

        foreach ($this->constructed['content']['crls'] as $crl) {
            $temp = match ($crl->index) {
                'other' => 5,
                default => 1,
            };
            if ($temp > $final) {
                $final = $temp;
            }
        }
        foreach ($this->constructed['content']['signerInfos'] as $signer) {
            $temp = match ($signer['version']) {
                'v3' => 3,
                default => 1,
            };
            if ($temp > $final) {
                $final = $temp;
            }
        }
        $temp = self::extensionMatch('id-data', $this->constructed['content']['encapContentInfo']['eContentType']) ? 1 : 3;
        if ($temp > $final) {
            $final = $temp;
        }
        $this->constructed['content']['version'] = "v$final";
    }

    public function calculateFileHash(string $hash): string
    {
        $hash = new Hash($hash);
        if (isset($this->constructed['content']['encapContentInfo']['eContent'])) {
            return $hash->hash((string) $this->constructed['content']['encapContentInfo']['eContent']);
        } elseif ($this->fp !== null) {
            return $hash->hash($this->fp);
        } else {
            throw new BadMethodCallException('There is nothing to hash');
        }
    }

    /**
     * @return array{
     *     version: string,
     *     sid: array{
     *         issuerAndSerialNumber: array{issuer: Choice, serialNumber: ASN1\Types\Integer},
     *     }|array{
     *         subjectKeyIdentifier: ASN1\Types\BaseType|Element,
     *     },
     *     digestAlgorithm: array{algorithm: string},
     *     signedAttrs: list<array{type: string, value: array<int|string, mixed>}>,
     *     signatureAlgorithm: array{algorithm: string},
     *     signature: string,
     * }
     */
    private function createSignedAttrSkeleton(X509 $x509, int $type): array
    {
        $this->constructed['content']['certificates'][] = ['certificate' => $x509];

        $sid = CMS::createSIDRID($x509, $type);
        // version is the syntax version number.  If the SignerIdentifier is
        // the CHOICE issuerAndSerialNumber, then the version MUST be 1.  If
        // the SignerIdentifier is subjectKeyIdentifier, then the version
        // MUST be 3.
        $version = $type === CMS::ISSUER_AND_DN ? 'v1' : 'v3';

        $signingTime = new \DateTimeImmutable('now', new \DateTimeZone(@date_default_timezone_get()));
        $hash = $this->calculateFileHash('sha256');
        $contentType = (string) $this->constructed['content']['encapContentInfo']['eContentType'];
        return [
            'version' => $version,
            'sid' => $sid,
            'digestAlgorithm' => ['algorithm' => 'id-sha256'],
            /*
            If [signedAttrs] is present, it MUST contain, at a minimum, the following two attributes:

            A content-type attribute having as its value the content type
            of the EncapsulatedContentInfo value being signed.  Section
            11.1 defines the content-type attribute.  However, the
            content-type attribute MUST NOT be used as part of a
            countersignature unsigned attribute as defined in Section 11.4.

            A message-digest attribute, having as its value the message
            digest of the content.  Section 11.2 defines the message-digest
            attribute.
            */
            'signedAttrs' => [
                ['type' => 'id-contentType', 'value' => [new OID($contentType)]],
                ['type' => 'id-messageDigest', 'value' => [new OctetString($hash)]],
                // the following aren't necessary but OpenSSL always includes them so i shall as well
                ['type' => 'id-signingTime', 'value' => ASN1::formatTime($signingTime)],
            ],
            'signatureAlgorithm' => ['algorithm' => '0.0'],
            'signature' => "\0",
        ];
    }

    public function recalculateHashAlgorithms(): void
    {
        $signers = $this->getSigners();
        $algos = [];
        foreach ($signers as $signer) {
            foreach ($algos as $algo) {
                if ($signer['digestAlgorithm']['algorithm'] === $algo['algorithm']) {
                    continue;
                }
            }
            $algos[] = $signer['digestAlgorithm'];
        }
        $this->constructed['content']['digestAlgorithms'] = $algos;
    }

    /**
     * @param array{
     *     version: string,
     *     sid: array{
     *         issuerAndSerialNumber: array{issuer: Choice, serialNumber: ASN1\Types\Integer},
     *     }|array{
     *         subjectKeyIdentifier: ASN1\Types\BaseType|Element,
     *     },
     *     digestAlgorithm: array{algorithm: string},
     *     signedAttrs?: list<array{type: string, value: array<int|string, mixed>}>,
     *     signatureAlgorithm: array{algorithm: string},
     *     signature: string,
     * } $skeleton
     */
    private function createSigner(array $skeleton): Signer
    {
        $signer = new Signer($skeleton);
        // make Signer point to SignedData
        $signer->cms = $this;
        $signer->compile();
        $this->compile();
        $this->constructed['content']['signerInfos'][] = $signer;
        // make Signer Constructed point to SignedData Constructed
        $signer->constructed->parent = $this->constructed['content']['signerInfos'];
        $signer->constructed->key = count($this->constructed['content']['signerInfos']) - 1;
        // [digestAlgorithms] is intended to list the message digest algorithms employed by all of the signers, in any
        // order, to facilitate one-pass signature verification. Implementations MAY fail to validate signatures that
        // use a digest algorithm that is not included in this set.
        $algorithms = $this->constructed['content']['digestAlgorithms'];
        if ($algorithms instanceof Constructed) {
            $algorithms = $algorithms->toArray();
        }
        $list = array_column($algorithms, 'algorithm');
        if (!in_array('id-sha256', $list)) {
            $this->constructed['content']['digestAlgorithms'][] = ['algorithm' => 'id-sha256'];
        }
        $this->calculateVersion();
        return $signer;
    }

    public function addESSSigner(X509 $x509, int $type = CMS::ISSUER_AND_DN): Signer
    {
        $skeleton = $this->createSignedAttrSkeleton($x509, $type);
        $hash = new Hash('sha256');
        $hash = $hash->hash($x509->getEncoded());
        $skeleton['signedAttrs'][] = [
            'type' => 'id-aa-signingCertificateV2',
            'value' => [[
                'certs' => [[
                    // hashAlgorithm is new to id-aa-signingCertificateV2 - in id-aa-signingCertificate it was *always* sha1
                    'hashAlgorithm' => ['algorithm' => 'id-sha256'],
                    'certHash' => new OctetString($hash),
                    'issuerSerial' => [
                        'issuer' => [['directoryName' => $x509['tbsCertificate']['issuer']]],
                        'serialNumber' => $x509['tbsCertificate']['serialNumber'],
                    ]
                ]]
            ]]
        ];
        return $this->createSigner($skeleton);
    }

    public function addNakedSigner(X509 $x509, int $type = CMS::ISSUER_AND_DN): Signer
    {
        // When [signedAttrs] is absent, the result is just the message digest of the [the encapContentInfo eContent OCTET STRING].
        // ...
        // [signedAttrs] is optional, but it MUST be present if the content type of the EncapsulatedContentInfo value being signed
        // is not id-data.
        $skeleton = $this->createSignedAttrSkeleton($x509, $type);
        unset($skeleton['signedAttrs']);
        return $this->createSigner($skeleton);
    }

    public function addSigner(X509 $x509, int $type = CMS::ISSUER_AND_DN): Signer
    {
        $skeleton = $this->createSignedAttrSkeleton($x509, $type);
        return $this->createSigner($skeleton);
    }

    public function addSignature(Signer $signer): void
    {
        $this->compile();
        $this->addCertificate(($signer->getCertificate()));
        $this->constructed['content']['signerInfos'][] = $signer;
        $signer->parent = $this->constructed['content']['signerInfos'];
        $signer->key = count($this->constructed['content']['signerInfos']) - 1;
        $signer->depth = $this->constructed['content']['signerInfos']->depth + 1;
    }

    /**
     * @return list<Signer>
     */
    public function getSigners(): array
    {
        $this->compile();
        $signers = [];
        foreach ($this->constructed['content']['signerInfos'] as $signer) {
            $signers[] = $signer;
        }
        return $signers;
    }

    public function findSigner(X509 $x509): ?Signer
    {
        $this->compile();
        foreach ($this->constructed['content']['signerInfos'] as $signer) {
            if ($signer->matchesX509($x509)) {
                return $signer;
            }
        }
        return null;
    }

    /**
     * @param string|resource $data
     */
    public function attach(mixed $data): void
    {
        if (!is_string($data) && !is_resource($data)) {
            throw new UnexpectedValueException('$data should be either a resource or a string');
        }
        if (is_resource($data)) {
            // the attached data replaces any content the message already has, just as a string does
            unset($this->constructed['content']['encapContentInfo']['eContent']);
            $this->fp = $data;
        } else {
            $this->constructed['content']['encapContentInfo']['eContent'] = $data;
        }
    }

    /**
     * Returns the signed content: the content the message has or, for detached signatures, the attached data
     */
    public function getContent(): string
    {
        if (isset($this->constructed['content']['encapContentInfo']['eContent'])) {
            return (string) $this->constructed['content']['encapContentInfo']['eContent'];
        }
        if ($this->fp === null) {
            throw new BadMethodCallException('There is no content');
        }
        $pos = ftell($this->fp);
        rewind($this->fp);
        $content = stream_get_contents($this->fp);
        fseek($this->fp, $pos);
        return $content;
    }

    public function detach(): void
    {
        $this->fp = null;
        unset($this->constructed['content']['encapContentInfo']['eContent']);
    }

    /**
     * @return list<X509>
     */
    public function getCertificates(): array
    {
        $certs = [];
        foreach ($this->constructed['content']['certificates'] as $cert) {
            switch (true) {
                // standard X509 cert
                case isset($cert['certificate']):
                    $certs[] = $cert['certificate'];
                //    break;
                // extended certificates are basically wrappers around regular X509 certs with unsigned attributes
                // living alongside the cert. this was intended for pre-v3 X509 certs where extensions were not
                // included
                //case isset($cert['extendedCertificate']): // obsolete
                //    if ($this->isSignedBy($cert['extendedCertificate']['certificate'])) {
                //        $signingCert = $cert['extendedCertificiate']['certificate'];
                //    }
                //    break;
                //case isset($cert['v1AttrCert']): // obsolete
                //    ['v1AttrCert']['acInfo'] = $AttributeCertificateInfoV1 ?
                //case isset($cert['v2AttrCert']):
                //    ['v2AttrCert']['acInfo'] = $AttributeCertificateInfo ?
                //case isset($cert['other']):
                //    ['other']['otherCert'] = ???
                //    continue 2;
            }
        }
        return $certs;
    }

    public function addCertificate(X509 $cert): void
    {
        $this->constructed['content']['certificates'][] = ['certificate' => $cert];
    }

    public function addCRL(CRL $crl): void
    {
        $this->constructed['content']['crls'][] = $crl;
    }

    public function validateSignature(bool $caonly = true): bool
    {
        $this->compile();

        $expected = count($this->constructed['content']['signerInfos']);
        if (!$expected) {
            return false;
        }

        $matches = 0;
        foreach ($this->constructed['content']['signerInfos'] as $signer) {
            if ($signer->validateSignature($caonly)) {
                $matches++;
            }
        }

        return $expected === $matches;
    }
}
