<?php

/**
 * Pure-PHP CMS / SignedData Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode CMS / SignedData / SignerInfo files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\CMS\SignedData;

use phpseclib4\Common\Functions\Arrays;
use phpseclib4\Crypt\Common\{AsymmetricKey, PrivateKey, PublicKey};
use phpseclib4\Crypt\{Hash, MLDSA};
use phpseclib4\Exception\{UnexpectedValueException, UnsupportedAlgorithmException};
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Types\{BaseType, BitString, ExplicitNull, OctetString, OID};
use phpseclib4\File\{ASN1, X509};
use phpseclib4\File\CMS\SignedData;
use phpseclib4\File\Common\{Signable, Structure};
use phpseclib4\File\Common\Traits\{ASN1Signature, DN, Extension};

use function array_key_last;
use function array_keys;
use function array_values;
use function chr;
use function count;
use function hash_equals;
use function is_array;
use function is_null;
use function is_string;
use function preg_replace;
use function str_replace;
use function strtolower;
use function substr;

/**
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class Signer extends Structure implements Signable
{
    use ASN1Signature;
    use DN;
    use Extension; // pretty much just for extensionMatch()

    /**
     * Return internal array representation
     *
     * @see X509::getDN()
     */
    public const DN_ARRAY = 0;
    /**
     * Return string
     *
     * @see X509::getDN()
     */
    public const DN_STRING = 1;
    /**
     * Return ASN.1 name string
     *
     * @see X509::getDN()
     */
    public const DN_ASN1 = 2;
    /**
     * Return OpenSSL compatible array
     *
     * @see X509::getDN()
     */
    public const DN_OPENSSL = 3;
    /**
     * Return canonical ASN.1 RDNs string
     *
     * @see X509::getDN()
     */
    public const DN_CANON = 4;
    /**
     * Return name hash for file indexing
     *
     * @see X509::getDN()
     */
    public const DN_HASH = 5;

    public ?SignedData $cms = null;
    public Constructed|null $parent = null;
    public int $depth = 0;
    public int|string $key;

    /**
     * @param Constructed|array<string, mixed>|null $signer
     */
    public function __construct(Constructed|array|null $signer = null)
    {
        $this->constructed = $signer ?? [];
    }

    /**
     * @param string|array<string, mixed>|Constructed $encoded
     */
    public static function load(string|array|Constructed $encoded): self
    {
        $signer = new self();
        $signer->constructed = is_string($encoded) ? self::loadString($encoded) : $encoded;
        return $signer;
    }

    private static function loadString(string $encoded): Constructed
    {
        $rules = [];
        $rules['signedAttrs']['*'] = self::mapInAttrs(...);
        $rules['unsignedAttrs']['*'] = self::mapInAttrs(...);
        $rules['sid']['issuerAndSerialNumber']['issuer']['rdnSequence']['*']['*'] = self::mapInDNs(...);
        $decoded = ASN1::decodeBER($encoded);
        return ASN1::mapConstructed($decoded, Maps\SignerInfo::MAP, $rules);
    }

    private function mapOutDNs(string $path): void
    {
        $dns = &Arrays::subArray($this->constructed, $path);
        if (!$dns) {
            return;
        }
        self::mapOutDNsInner($dns);
    }

    public function toString(array $options = []): string
    {
        self::mapOutAttrs('signedAttrs', $this->constructed);
        self::mapOutAttrs('unsignedAttrs', $this->constructed);
        $this->mapOutDNs('sid/issuerAndSerialNumber/issuer/rdnSequence');

        return ASN1::encodeDER($this->constructed, Maps\SignerInfo::MAP);
    }

    /**
     * @return array{
     *     type: int,
     *     children?: array<string, mixed>,
     *     mapping?: array<int, string>,
     *     min?: int,
     *     max?: int,
     *     constant?: int,
     *     class?: int,
     *     cast?: int,
     *     optional?: true,
     *     explicit?: true,
     *     implicit?: true,
     *     default?: mixed,
     * }|null
     */
    private static function getAttrMapping(string $attrType): array|null
    {
        return match ($attrType) {
            'id-aa-signingCertificate' => Maps\SigningCertificate::MAP,
            'id-aa-signingCertificateV2' => Maps\SigningCertificateV2::MAP,
            'id-aa-CMSAlgorithmProtection' => Maps\CMSAlgorithmProtection::MAP,
            'id-aa-timeStampToken' => Maps\TimeStampToken::MAP,
            'pkcs-9-at-smimeCapabilities' => Maps\SMIMECapabilities::MAP,
            default => null
        };
    }

    /**
     * @param array<string, mixed>|Constructed|Element $info
     */
    private static function mapOutAttrs(string $idx, array|Constructed|Element &$info): void
    {
        if ($info instanceof Element || !isset($info[$idx]) || $info[$idx] instanceof Element) {
            return;
        }
        $attrs = &$info[$idx];
        $keys = is_array($attrs) ? array_keys($attrs) : $attrs->keys();
        foreach ($keys as $i) {
            switch (true) {
                case $attrs[$i] instanceof Element:
                case $attrs[$i]['value'] instanceof Element:
                case $attrs[$i] instanceof Constructed && $attrs[$i]->hasEncoded():
                    continue 2;
            }

            $id = (string) $attrs[$i]['type'];
            $values = &$attrs[$i]['value'];
            $map = self::getAttrMapping($id);
            if (is_null($map)) {
                continue;
            }
            foreach ($values as $j => $value) {
                if ($id === 'id-aa-signingCertificate' || $id === 'id-aa-signingCertificateV2') {
                    $dns = &Arrays::subArrayWithWildcards($values[$j], 'certs/*/issuerSerial/issuer/*/directoryName/rdnSequence');
                    if ($dns) {
                        self::mapOutDNsInner($dns);
                        $value = $values[$j];
                    }
                }
                if ($value instanceof BaseType) {
                    if ($value instanceof Constructed) {
                        $value->invalidateCache();
                    }
                    ASN1::encodeDER($value, $map);
                } else {
                    $temp = ASN1::encodeDER($value, $map);
                    $values[$j] = ASN1::map(ASN1::decodeBER($temp), $map);
                    $values[$j]->enableForcedCache();
                }
            }
        }

        if ($attrs instanceof Constructed) {
            if (count($attrs) - 1 != $attrs->lastKey()) {
                $attrs->rekey();
            }
        } else {
            if (count($attrs) - 1 != array_key_last($attrs)) {
                $attrs = array_values($attrs);
            }
        }
    }

    public static function mapInAttrs(Constructed $attr): void
    {
        if (self::extensionMatch('id-aa-timeStampToken', $attr['type'])) {
            ASN1::disableCacheInvalidation();
            // cache invalidation is a global setting: turn it back on even when decoding fails
            try {
                for ($i = 0; $i < count($attr['value']); $i++) {
                    $token = SignedData::load((string) $attr['value'][$i]);
                    // load() has already decoded the ContentInfo down to the signers, which copied their depths from
                    // their parents as they were decoded, so each of them has to be updated
                    $depth = $attr['value']->depth + 1;
                    $token->constructed->depth = $depth;
                    $token->constructed['content']->depth = $depth + 1;
                    $token->constructed['content']['signerInfos']->depth = $depth + 2;
                    foreach ($token->constructed['content']['signerInfos'] as $signer) {
                        $signer->depth = $depth + 3;
                        $signer->constructed->depth = $depth + 3;
                    }
                    $attr['value'][$i] = $token;
                }
            } finally {
                ASN1::enableCacheInvalidation();
            }
            return;
        }
        $map = self::getAttrMapping("$attr[type]");
        if (is_null($map)) {
            return;
        }
        $rules = [];
        switch ($attr['type']) {
            case 'id-aa-signingCertificate':
            case 'id-aa-signingCertificateV2':
                $rules['certs']['*']['issuerSerial']['issuer']['*']['directoryName']['rdnSequence']['*']['*'] = self::mapInDNs(...);
        }
        // the attributes mapped here are SEQUENCEs, which ANY hands back as an Element
        for ($i = 0; $i < count($attr['value']); $i++) {
            if (!$attr['value'][$i] instanceof Element) {
                throw new UnexpectedValueException("Malformed $attr[type] attribute");
            }
        }
        ASN1::disableCacheInvalidation();
        // cache invalidation is a global setting: turn it back on even when decoding fails
        try {
            for ($i = 0; $i < count($attr['value']); $i++) {
                $value = ASN1::mapConstructed(ASN1::decodeBER($attr['value'][$i]->value), $map, $rules);
                // the depth is set before anything is decoded because the depths of the children are based on it
                $value->depth = $attr['value']->depth + 1;
                $attr['value'][$i] = $value;
                $attr['value'][$i]->parent = $attr['value'];
                $attr['value'][$i]->key = $i;
            }
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    /**
     * @return list<string>
     */
    public function listSignedAttrs(): array
    {
        $names = [];
        foreach ($this->constructed['signedAttrs'] as $attr) {
            $names[] = (string) $attr['type'];
        }
        return $names;
    }

    public function hasSignedAttr(string $type): bool
    {
        return $this->getSignedAttr($type) !== null;
    }

    public function getSignedAttr(string $type): ?Constructed
    {
        $this->compile();
        foreach ($this->constructed['signedAttrs'] as $attr) {
            if (self::extensionMatch($type, $attr['type'])) {
                return $attr['value'];
            }
        }
        return null;
    }

    public function setSignedAttr(string $type, mixed $value): void
    {
        $this->compile();
        for ($i = 0; $i < count($this->constructed['signedAttrs']); $i++) {
            $attr = &$this->constructed['signedAttrs'][$i];
            if (self::extensionMatch($type, $attr['type'])) {
                $attr['value'] = [$value];
                return;
            }
        }
        $this->constructed['signedAttrs'][] = ['type' => $type, 'value' => [$value]];
    }

    /**
     * @return list<string>
     */
    public function listUnsignedAttrs(): array
    {
        $names = [];
        foreach ($this->constructed['unsignedAttrs'] as $attr) {
            $names[] = (string) $attr['type'];
        }
        return $names;
    }

    public function hasUnsignedAttr(string $type): bool
    {
        return $this->getUnsignedAttr($type) !== null;
    }

    public function getUnsignedAttr(string $type): ?Constructed
    {
        $this->compile();
        foreach ($this->constructed['unsignedAttrs'] as $attr) {
            if (self::extensionMatch($type, $attr['type'])) {
                return $attr['value'];
            }
        }
        return null;
    }

    public function setUnsignedAttr(string $type, mixed $value): void
    {
        $this->compile();
        for ($i = 0; $i < count($this->constructed['unsignedAttrs']); $i++) {
            $attr = &$this->constructed['unsignedAttrs'][$i];
            if (self::extensionMatch($type, $attr['type'])) {
                $attr['value'] = [$value];
                return;
            }
        }
        $this->constructed['unsignedAttrs'][] = ['type' => $type, 'value' => [$value]];
    }

    public function matchesX509(X509 $x509): bool
    {
        /*
          The recipient MAY obtain the correct public key for the signer
          by any means, but the preferred method is from a certificate obtained
          from the SignedData certificates field.
        */
        $ESSCertID = $this->getSignedAttr('id-aa-signingCertificate');
        $ESSCertIDv2 = $this->getSignedAttr('id-aa-signingCertificateV2');
        if (isset($ESSCertIDv2) || isset($ESSCertID)) {
            if (isset($ESSCertIDv2)) {
                $expected = $ESSCertIDv2[0]['certs'][0];
                $hash = preg_replace('#^id-#', '', (string) $expected['hashAlgorithm']['algorithm']);
            } else {
                $expected = $ESSCertID[0]['certs'][0];
                $hash = 'sha1';
            }
            $expectedHash = (string) $expected['certHash'];
            // issuerSerial is OPTIONAL (RFC 2634 § 5.4.1 / RFC 5035 § 4); when it's absent the certHash
            // alone identifies the certificate
            if (isset($expected['issuerSerial'])) {
                $expectedCert = [
                    'issuerAndSerialNumber' => [
                        'issuer' => $expected['issuerSerial']['issuer'][0]['directoryName'],
                        'serialNumber' => $expected['issuerSerial']['serialNumber'],
                    ]
                ];
            }
            $hash = new Hash($hash);
        }
        if (isset($expected)) {
            // @phpstan-ignore variable.undefined (isset($expected) is only possible if the ESS block above completed, which assigned $hash; a failing new Hash() throws before any read)
            $certHash = $hash->hash($x509->getEncoded());
            // @phpstan-ignore variable.undefined (isset($expected) is only possible if the ESS block above completed, which assigned $expectedHash)
            if (!hash_equals($expectedHash, $certHash)) {
                return false;
            }
            // uncomment the following out to look at EITHER the ESS attribute or $this->>signer['sid']
            //if (!isset($expectedCert) || $cert->isIssuerOf($expectedCert)) {
            //    return $cert;
            //}
            //continue;
            // "The digitalSignature bit is asserted when the subject public key
            //  is used for verifying digital signatures, other than signatures on
            //  certificates (bit 5) and CRLs (bit 6)"
            // -- https://datatracker.ietf.org/doc/html/rfc5280#page-30
            //
            // in spite of the above, a lot of EU certs use nonRepudiation, exclusively,
            // so we'll support that as well
            if (isset($expectedCert) && !$x509->isIssuerOf($expectedCert, ['digitalSignature', 'nonRepudiation'])) {
                return false;
            }
        }

        return $x509->isIssuerOf($this->constructed['sid'], ['digitalSignature', 'nonRepudiation']);
    }

    public function getCertificate(): ?X509
    {
        foreach ($this->cms['content']['certificates'] as $cert) {
            switch (true) {
                // standard X509 cert
                case isset($cert['certificate']):
                    $cert = $cert['certificate'];
                    break;
                // extended certificates are basically wrappers around regular X509 certs with unsigned attributes
                // living alongside the cert. this was intended for pre-v3 X509 certs where extensions were not
                // included
                case isset($cert['extendedCertificate']): // obsolete
                    //$cert = $cert['extendedCertificiate']['certificate'];
                    //break;
                case isset($cert['v1AttrCert']): // obsolete
                    // ['v1AttrCert']['acInfo'] = $AttributeCertificateInfoV1 ?
                case isset($cert['v2AttrCert']):
                    // ['v2AttrCert']['acInfo'] = $AttributeCertificateInfo ?
                case isset($cert['other']):
                    // ['other']['otherCert'] = ???
                    continue 2;
            }
            if ($this->matchesX509($cert)) {
                return $cert;
            }
        }
        return null;
    }

    private function setHash(string $hash): void
    {
        $origHash = strtolower($hash);
        $hash = match (str_replace('-', '/', $hash)) {
            'md2' => 'md2',
            'md4' => 'md4',
            'md5' => 'md5',
            'sha1' => 'id-sha1',
            'sha256' => 'id-sha256',
            'sha384' => 'id-sha384',
            'sha224' => 'id-sha224',
            'sha512/224' => 'id-sha512/224',
            'sha512/256' => 'id-sha512/256',
            'sha512' => 'id-sha512',
            'sha3/224' => 'id-sha3/224',
            'sha3/256' => 'id-sha3/256',
            'sha3/384' => 'id-sha3/384',
            'sha3/512' => 'id-sha3/512',
            default => null
        };
        if (!isset($hash)) {
            throw new UnsupportedAlgorithmException("$origHash is not a supported algorithm: try md2, md4, md5, sha1, sha224, sha256, sha384, sha512, sha512/224, sha512/256, sha3/224, sha3/256, sha3/384 or sha3/512 instead");
        }
        $hashObj = new Hash($origHash);
        $this->compile();
        $this->constructed['digestAlgorithm'] = ['algorithm' => $hash];
        if (count($this->constructed['signedAttrs'])) {
            $messageDigest = $this->cms->calculateFileHash($origHash);
            // explicitly setting the following to OctetString is necessary because AttributeValue is type ANY and
            // if ANY is encountered with a string ASN1::encodeDER will assume the type is UTF8_STRING - not OCTET_STRING.
            $this->setSignedAttr('id-messageDigest', new OctetString($messageDigest));
            for ($i = 0; $i < count($this->constructed['signedAttrs']); $i++) {
                $attr = &$this->constructed['signedAttrs'][$i];
                if (self::extensionMatch('id-aa-signingCertificateV2', $attr['type'])) {
                    $checkKeyUsage = X509::isCheckKeyUsageEnabled();
                    if ($checkKeyUsage) {
                        X509::ignoreKeyUsage();
                    }
                    // key usage checking mustn't stay off if getCertificate() throws
                    try {
                        $cert = $this->getCertificate();
                    } finally {
                        if ($checkKeyUsage) {
                            X509::checkKeyUsage();
                        }
                    }
                    if (!isset($cert)) {
                        throw new UnexpectedValueException('Unable to find matching id-aa-signingCertificateV2 certificate');
                    }
                    $attr['value'][0]['certs'][0]['hashAlgorithm'] = ['algorithm' => $hash];
                    // explicitly setting the following to OctetString isn't needed as Hash is type OCTET_STRING, however,
                    // since we're explicitly setting it for id-messageDigest, above, we might as well be consistent
                    $attr['value'][0]['certs'][0]['certHash'] = new OctetString($hashObj->hash($cert->getEncoded()));
                }
            }
        }
        $this->cms->recalculateHashAlgorithms();
    }

    public function validateSignature(bool $caonly = true): bool
    {
        if (count($this->constructed['signedAttrs'])) {
            $messageDigest = $this->cms->calculateFileHash(preg_replace('#^id-#', '', (string) $this->constructed['digestAlgorithm']['algorithm']));
            $expectedDigest = $this->getSignedAttr('id-messageDigest');
            if (!isset($expectedDigest)) {
                return false;
            }
            if (!hash_equals($messageDigest, (string) $expectedDigest[0])) {
                return false;
            }

            // "The content-type attribute type MUST be present whenever signed attributes are present in signed-data"
            // -- https://www.rfc-editor.org/rfc/rfc5652#section-11.1
            //
            // "If the SignedData signerInfo includes signedAttributes, then the content-type attribute value MUST match
            //  the SignedData encapContentInfo eContentType value."
            // -- https://www.rfc-editor.org/rfc/rfc5652#section-5.6
            $contentType = $this->getSignedAttr('id-contentType');
            if (!isset($contentType) || count($contentType) !== 1 || !$contentType[0] instanceof OID) {
                return false;
            }
            $eContentType = $this->cms['content']['encapContentInfo']['eContentType'];
            $eContentType = $eContentType instanceof OID ? $eContentType : new OID((string) $eContentType);
            if ($contentType[0]->value !== $eContentType->value) {
                return false;
            }

            // CMSAlgorithmProtection protects against algorithm substitution attacks. for SignedData,
            // digestAlgorithm and signatureAlgorithm both need to match what's in the SignerInfo:
            //
            // "If the fields are not the same (modulo encoding), then signature validation MUST fail."
            // -- https://www.rfc-editor.org/rfc/rfc6211#section-3.1
            //
            // macAlgorithm is only for AuthenticatedData and, per the ASN.1 in RFC 6211 section 2, must be absent
            $protection = $this->getSignedAttr('id-aa-CMSAlgorithmProtection');
            if (isset($protection)) {
                if (count($protection) !== 1 || !$protection[0] instanceof Constructed) {
                    return false;
                }
                $protection = $protection[0];
                if (isset($protection['macAlgorithm']) || !isset($protection['signatureAlgorithm'])) {
                    return false;
                }
                if (self::encodeAlgorithmIdentifier($protection['digestAlgorithm']) !== self::encodeAlgorithmIdentifier($this->constructed['digestAlgorithm'])) {
                    return false;
                }
                if (self::encodeAlgorithmIdentifier($protection['signatureAlgorithm']) !== self::encodeAlgorithmIdentifier($this->constructed['signatureAlgorithm'])) {
                    return false;
                }
            }
        }

        $signingCert = $this->getCertificate();
        if (!isset($signingCert)) {
            return false;
        }

        $algo = (string) $this->constructed['signatureAlgorithm']['algorithm'];
        if ($algo === 'rsaEncryption') {
            $algo = match ((string) $this->constructed['digestAlgorithm']['algorithm']) {
                'id-md2' => 'md2WithRSAEncryption',
                'id-md5' => 'md5WithRSAEncryption',
                'id-sha1' => 'sha1WithRSAEncryption',
                'id-sha224' => 'sha224WithRSAEncryption',
                'id-sha256' => 'sha256WithRSAEncryption',
                'id-sha384' => 'sha384WithRSAEncryption',
                'id-sha512' => 'sha512WithRSAEncryption',
                'id-sha512/224' => 'sha512-224WithRSAEncryption',
                'id-sha512/256' => 'sha512-256WithRSAEncryption',
                default => null
            };
            if (!isset($algo)) {
                throw new UnsupportedAlgorithmException($this->constructed['digestAlgorithm']['algorithm'] . ' is not a supported digest algorithm');
            }
        }
        // some signers (eg. BouncyCastle based ones) put the public key algorithm (id-ecPublicKey) in
        // signatureAlgorithm, with the hash given separately in digestAlgorithm, as is done with rsaEncryption
        if ($algo === 'id-ecPublicKey') {
            $algo = match ((string) $this->constructed['digestAlgorithm']['algorithm']) {
                'id-sha1' => 'ecdsa-with-SHA1',
                'id-sha224' => 'ecdsa-with-SHA224',
                'id-sha256' => 'ecdsa-with-SHA256',
                'id-sha384' => 'ecdsa-with-SHA384',
                'id-sha512' => 'ecdsa-with-SHA512',
                default => null
            };
            if (!isset($algo)) {
                throw new UnsupportedAlgorithmException($this->constructed['digestAlgorithm']['algorithm'] . ' is not a supported digest algorithm');
            }
        }
        /*
        The IMPLICIT [0] tag in the signedAttrs is not used for the DER
        encoding, rather an EXPLICIT SET OF tag is used.  That is, the DER
        encoding of the EXPLICIT SET OF tag, rather than of the IMPLICIT [0]
        tag, MUST be included in the message digest calculation along with
        the length and content octets of the SignedAttributes value.
        */
        $signatureSubject = count($this->constructed['signedAttrs']) ?
            chr(ASN1::TYPE_SET | 0x20) . substr((string) $this->constructed['signedAttrs'], 1) :
            $this->cms->getContent();

        if ($caonly && !$signingCert->validateSignature()) {
            return false;
        }

        // for X509's, CRL's and CSR's signatures are BIT STRINGs. for CMS's they're OCTET STRINGs.
        return self::validateSignatureHelper(
            $signingCert->getPublicKey(),
            $algo,
            new BitString("\0" . $this->constructed['signature']),
            $signatureSubject
        );
    }

    /**
     * DER encodes an AlgorithmIdentifier so that two of them can be compared
     *
     * NULL parameters are treated the same as absent parameters. RFC 4055 section 2.1 says that both "MUST" be
     * accepted "as legal and equivalent encodings" and implementations differ in which one they use.
     *
     * @param Constructed|array<string, mixed> $algorithm
     */
    private static function encodeAlgorithmIdentifier(Constructed|array $algorithm): string
    {
        $result = ['algorithm' => $algorithm['algorithm']];
        if (isset($algorithm['parameters'])) {
            $parameters = $algorithm['parameters'];
            $isNull = $parameters instanceof ExplicitNull || ($parameters instanceof Element && $parameters->value === "\x05\x00");
            if (!$isNull) {
                $result['parameters'] = $parameters;
            }
        }
        return ASN1::encodeDER($result, Maps\AlgorithmIdentifier::MAP);
    }

    public function getSignableSection(): string
    {
        if (count($this->constructed['signedAttrs'] ?? [])) {
            $this->compile();
            return chr(ASN1::TYPE_SET | 0x20) . substr((string) $this->constructed['signedAttrs'], 1);
        } else {
            return $this->cms->getContent();
        }
    }

    public function setSignature(string $signature): void
    {
        $this->constructed['signature'] = new OctetString("$signature");
    }

    /**
     * Identify signature algorithm from private key
     *
     * @throws UnsupportedAlgorithmException if the algorithm is unsupported
     */
    public function identifySignatureAlgorithm(#[\SensitiveParameter] PrivateKey $key): void
    {
        $algorithm = self::identifySignatureAlgorithmHelper($key);
        $this->constructed['signatureAlgorithm'] = $algorithm;
        // identifySignatureAlgorithmHelper() gets the hash from the public key as well
        $publicKey = $key->getPublicKey();
        // ML-DSA keys have no hash of their own. SHA-512 is the one digest every parameter set
        // has to support (RFC 9882, section 3.3)
        /** @var AsymmetricKey&PublicKey $publicKey */
        $this->setHash($publicKey instanceof MLDSA ? 'sha512' : (string) $publicKey->getHash());
    }

    public function copySigningX509Attributes(X509 $x509): void
    {
        $expected = $this->getCertificate();
        $addCert = true;
        if (isset($expected)) {
            $expected = (string) $expected;
            $total = 0;
            // we only want to replace the cert if there's only one signer using that cert
            foreach ($this->cms->getSigners() as $signer) {
                $found = (string) $signer->getCertificate();
                if ($found === $expected) {
                    $total++;
                }
            }
            if ($total === 1) {
                $addCert = false;
                for ($i = 0; $i < count($this->cms['content']['certificates']); $i++) {
                    if (isset($this->cms['content']['certificates'][$i]['certificate'])) {
                        $found = (string) $this->cms['content']['certificates'][$i]['certificate'];
                        if ($found === $expected) {
                            $this->cms['content']['certificates'][$i]['certificate'] = $x509;
                        }
                    }
                    if (isset($this->cms['content']['certificates'][$i]['extendedCertificate']['certificate'])) {
                        $found = (string) $this->cms['content']['certificates'][$i]['extendedCertificate']['certificate'];
                        if ($found === $expected) {
                            $this->cms['content']['certificates'][$i]['extendedCertificate']['certificate'] = $x509;
                        }
                    }
                }
            }
        }
        if ($addCert) {
            $this->cms->addCertificate($x509);
        }
        $sid = ['issuerAndSerialNumber' =>
            [
                'issuer' => $x509['tbsCertificate']['issuer'],
                'serialNumber' => $x509['tbsCertificate']['serialNumber'],
            ]
        ];
        $this->constructed['sid'] = $sid;
        $this->constructed['version'] = 'v1';
        for ($i = 0; $i < count($this->constructed['signedAttrs']); $i++) {
            $attr = &$this->constructed['signedAttrs'][$i];
            if (self::extensionMatch('id-aa-signingCertificateV2', $attr['type'])) {
                $hash = preg_replace('#^id-#', '', (string) $attr['value'][0]['certs'][0]['hashAlgorithm']['algorithm']);
                $hash = new Hash($hash);
                $attr['value'][0]['certs'][0]['certHash'] = new OctetString($hash->hash($x509->getEncoded()));
                // the following errors out and idk why
                //$attr['value'][0]['certs'][0]['issuerSerial']['issuer'][0]['directoryName'] = $x509['tbsCertificate']['issuer'];
                // consequently we do this:
                $attr['value'][0]['certs'][0]['issuerSerial']['issuer'][0] = ['directoryName' => $x509['tbsCertificate']['issuer']];
                $attr['value'][0]['certs'][0]['issuerSerial']['serialNumber'] = $x509['tbsCertificate']['serialNumber'];
                break;
            }
        }
    }
}
