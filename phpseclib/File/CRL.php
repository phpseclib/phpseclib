<?php

/**
 * Pure-PHP CRL Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode Certificate Revocation Lists (CRL).
 *
 * The extensions are from {@link http://tools.ietf.org/html/rfc5280 RFC5280} and
 * {@link http://web.archive.org/web/19961027104704/http://www3.netscape.com/eng/security/cert-exts.html Netscape Certificate Extensions}.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2025-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File;

use phpseclib4\Common\Functions\{Arrays, Strings};
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Exception\{UnexpectedValueException, UnsupportedAlgorithmException};
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Maps\CRLReason;
use phpseclib4\File\ASN1\Types\{BaseType, BitString, Choice, OctetString, OID};
use phpseclib4\File\Common\Signable;
use phpseclib4\File\Common\Traits\{ASN1Signature, DN, Extension};
use phpseclib4\Math\BigInteger;

use function array_diff_key;
use function array_keys;
use function array_values;
use function chunk_split;
use function count;
use function date_default_timezone_get;
use function is_array;
use function is_bool;
use function is_string;
use function strtolower;

/**
 * Pure-PHP CRL Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 * @implements \ArrayAccess<string, mixed>
 * @implements \Iterator<string, mixed>
 */
class CRL implements \ArrayAccess, \Countable, \Iterator, Signable, \Stringable
{
    use Extension;
    use DN;
    use ASN1Signature;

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

    /**
     * @var Constructed|array<string, mixed>
     */
    private Constructed|array $crl;
    private bool $hideFullDecode = false;

    /**
     * Binary key flag
     */
    private static bool $binary = false;

    public function __construct()
    {
        ASN1::loadOIDs('X509');

        $date = new \DateTimeImmutable('now', new \DateTimeZone(@date_default_timezone_get()));

        $this->crl = [
            'tbsCertList' => [
                'version' => 'v2',
                'signature' => ['algorithm' => '0.0'],
                'issuer' => ['rdnSequence' => []],
                'thisUpdate' => ASN1::formatTime($date),
            ],
            'signatureAlgorithm' => [
                'algorithm' => '0.0',
            ],
            'signature' => "\0",
        ];
    }

    /**
     * @param string|array<string, mixed>|Constructed $crl
     */
    public static function load(string|array|Constructed $crl, int $mode = ASN1::FORMAT_AUTO_DETECT): CRL
    {
        $new = new self();
        $new->crl = is_string($crl) ? self::loadString($crl, $mode) : $crl;
        return $new;
    }

    private static function loadString(string $crl, int $mode): Constructed
    {
        if ($mode !== ASN1::FORMAT_DER) {
            $newcrl = ASN1::extractBER($crl);
            if ($mode === ASN1::FORMAT_PEM && $crl == $newcrl) {
                throw new UnexpectedValueException('Unable to decode PEM');
            }
            $crl = $newcrl;
        }

        $decoded = ASN1::decodeBER($crl);

        $rules = [];
        $rules['tbsCertList']['issuer']['rdnSequence']['*']['*'] = self::mapInDNs(...);
        $rules['tbsCertList']['crlExtensions']['*'] = self::mapInExtensions(...);
        $rules['tbsCertList']['revokedCertificates']['*']['crlEntryExtensions']['*'] = self::mapInExtensions(...);

        return ASN1::mapConstructed($decoded, Maps\CertificateList::MAP, $rules);
    }

    public function __debugInfo(): array
    {
        if ($this->hideFullDecode) {
            $this->hideFullDecode = false;
            return ['value' => (string) $this];
        }
        $this->compile();
        return $this->crl->__debugInfo();
    }

    /**
     * @return list<string>
     */
    public function keys(): array
    {
        return $this->crl instanceof Constructed ? $this->crl->keys() : array_keys($this->crl);
    }

    public function &offsetGet(mixed $offset): mixed
    {
        $this->compile();
        return $this->crl[$offset];
    }

    public function offsetExists(mixed $offset): bool
    {
        return isset($this->crl[$offset]);
    }

    public function offsetSet(mixed $offset, mixed $value): void
    {
        $this->crl[$offset] = $value;
    }

    public function offsetUnset(mixed $offset): void
    {
        unset($this->crl[$offset]);
    }

    /**
     * @return list<BaseType|Element|array<mixed>>
     */
    public function getDNProps(string $propName): array
    {
        return $this->getIssuerDNProps($propName);
    }

    public function hasDNProp(string $propName): bool
    {
        return $this->hasIssuerDNProp($propName);
    }

    /**
     * @return ($format is self::DN_ARRAY ? array{rdnSequence: array<int, mixed>} : (
     *     $format is self::DN_OPENSSL ? array<string, string|BaseType|list<string|BaseType>> : string
     * ))
     */
    public function getDN(int $format = self::DN_STRING): array|string
    {
        return $this->getIssuerDN($format);
    }

    /**
     * @param array<string, mixed>|string|Element $props
     */
    public function setDN(array|string|Element $props): void
    {
        $this->setIssuerDN($props);
    }

    public function resetDN(): void
    {
        self::resetIssuerDN();
    }

    public function hasIssuerDNProp(string $propName): bool
    {
        $this->decodeElementDN('issuer');
        return self::hasDNPropsInternal($this->crl['tbsCertList']['issuer'], $propName);
    }

    /**
     * @return list<BaseType|Element|array<mixed>>
     */
    public function getIssuerDNProps(string $propName): array
    {
        $this->decodeElementDN('issuer');
        return self::retrieveDNProps($this->crl['tbsCertList']['issuer'], $propName);
    }

    /**
     * @return ($format is self::DN_ARRAY ? array{rdnSequence: array<int, mixed>} : (
     *     $format is self::DN_OPENSSL ? array<string, string|BaseType|list<string|BaseType>> : string
     * ))
     */
    public function getIssuerDN(int $format = self::DN_STRING): array|string
    {
        $this->decodeElementDN('issuer');
        return self::formatDN($this->crl['tbsCertList']['issuer'], $format);
    }

    /**
     * @param array<string, mixed>|string|Element $props
     */
    public function setIssuerDN(array|string|Element $props): void
    {
        self::setDNInternal($this->crl['tbsCertList']['issuer'], $props);
    }

    public function resetIssuerDN(): void
    {
        self::setDNInternal($this->crl['tbsCertList']['issuer'], []);
    }

    /**
     * A DN that was set to an Element is decoded the way any other Element is: by encoding and reloading
     */
    private function decodeElementDN(string $which): void
    {
        if ($this->crl['tbsCertList'][$which] instanceof Element) {
            $this->compile();
        }
    }

    public function isRevoked(BigInteger|X509 $sn): bool
    {
        $idx = $this->getRevokedIndex($sn);
        return isset($idx);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getRevokedInfo(BigInteger|X509 $sn): ?array
    {
        $this->compile();
        $idx = $this->getRevokedIndex($sn);
        return isset($idx) ? $this->crl['tbsCertList']['revokedCertificates'][$idx]->toArray() : null;
    }

    public function getRevokedIndex(BigInteger|X509 $sn): ?int
    {
        if ($sn instanceof X509) {
            $sn = $sn['tbsCertificate']['serialNumber'];
        }
        if (!isset($this->crl['tbsCertList']['revokedCertificates'])) {
            return null;
        }
        $list = &$this->crl['tbsCertList']['revokedCertificates'];
        $total = count($list);
        for ($i = 0; $i < $total; $i++) {
            if ($list[$i]['userCertificate']->equals($sn)) {
                unset($list[$i]->decoded);
                return $i;
            }
            unset($list[$i]->decoded);
        }
        return null;
    }

    /**
     * @return array<int|string, array{revocationDate: string, reason?: string}|list<array{
     *     revocationDate: string,
     *     reason?: string,
     * }>>
     */
    public function getRevokedAsArray(): array
    {
        $this->compile();
        $result = [];
        if (!isset($this->crl['tbsCertList']['revokedCertificates'])) {
            return $result;
        }
        $list = &$this->crl['tbsCertList']['revokedCertificates'];
        $total = count($list);
        for ($i = 0; $i < $total; $i++) {
            $temp = ['revocationDate' => (string) $list[$i]['revocationDate']];
            if (isset($list[$i]['crlEntryExtensions'])) {
                foreach ($list[$i]['crlEntryExtensions'] as $entry) {
                    if ($entry['extnId'] == 'id-ce-cRLReasons') {
                        $temp['reason'] = (string) $entry['extnValue'];
                        break;
                    }
                }
            }
            $hex = $list[$i]['userCertificate']->toHex();
            if (!isset($result[$hex])) {
                $result[$hex] = $temp;
            } else {
                if (isset($result[$hex]['revocationDate'])) {
                    $result[$hex] = [$result[$hex]];
                }
                $result[$hex][] = $temp;
            }
            unset($list[$i]->decoded);
        }
        return $result;
    }

    public function numRevoked(): int
    {
        if (!isset($this->crl['tbsCertList']['revokedCertificates'])) {
            return 0;
        }
        return count($this->crl['tbsCertList']['revokedCertificates']);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getRevokedByIndex(int $idx): ?array
    {
        $this->compile();
        if (!isset($this->crl['tbsCertList']['revokedCertificates'][$idx])) {
            return null;
        }
        return $this->crl['tbsCertList']['revokedCertificates'][$idx]->toArray();
    }

    public function revoke(BigInteger|X509 $cert, ?string $reason = null, \DateTimeInterface|string|null $date = null): void
    {
        static $validReasons;
        if (!isset($validReasons)) {
            $validReasons = [];
            foreach (self::listValidRevocationReasons() as $subreason) {
                $validReasons[strtolower($subreason)] = $subreason;
            }
        }
        $temp = [];
        $temp['userCertificate'] = $cert instanceof X509 ? $cert['tbsCertificate']['serialNumber'] : $cert;
        $temp['revocationDate'] = ASN1::formatTime($date ?? 'now');
        if (isset($reason)) {
            $lower = strtolower($reason);
            if (!isset($validReasons[$lower])) {
                throw new UnexpectedValueException('Invalid reason presented - call CRL::listValidRevocationReasons() to see a list of valid reasons');
            }
            $temp['crlEntryExtensions'][] = [
                'extnId' => 'id-ce-cRLReasons',
                'critical' => false,
                'extnValue' => $validReasons[$lower],
            ];
        }

        $this->crl['tbsCertList']['revokedCertificates'][] = $temp;
    }

    // returns true if the cert you're trying to revoke is in the cert
    // and false if it's not
    public function unrevoke(BigInteger|X509 $cert): bool
    {
        $idx = $this->getRevokedIndex($cert);
        if (!isset($idx)) {
            return false;
        }
        $list = &$this->crl['tbsCertList']['revokedCertificates'];
        unset($list[$idx]);
        if (!count($list)) {
            unset($this->crl['tbsCertList']['revokedCertificates']);
        } elseif ($list instanceof Constructed) {
            $list->rekey();
        } else {
            $list = array_values($list);
        }
        return true;
    }

    /**
     * Alias for setThisDate
     */
    public function setLastDate(\DateTimeInterface|string $date): void
    {
        $this->setThisDate($date);
    }

    /**
     * Set this date
     */
    public function setThisDate(\DateTimeInterface|string $date): void
    {
        $this->crl['tbsCertList']['thisUpdate'] = ASN1::formatTime($date);
    }

    /**
     * Set next date
     */
    public function setNextDate(\DateTimeInterface|string $date): void
    {
        $this->crl['tbsCertList']['nextUpdate'] = ASN1::formatTime($date);
    }

    /**
     * @return list<string>
     */
    public static function listValidRevocationReasons(): array
    {
        return array_values(CRLReason::MAP['mapping']);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(bool $convertPrimitives = false): array
    {
        $this->compile();

        $tbs = $this->crl['tbsCertList'];
        if (!isset($tbs['revokedCertificates'])) {
            return $this->crl->toArray($convertPrimitives);
        }
        $list = $tbs['revokedCertificates'];

        // convert everything except revokedCertificates the normal way.
        // modifying $tbs->decoded directly (vs offsetUnset) doesn't invalidate the encoded cache
        $tbsDecoded = $tbs->decoded;
        $tbs->decoded = array_diff_key($tbsDecoded, ['revokedCertificates' => true]);
        try {
            $result = $this->crl->toArray($convertPrimitives);
        } finally {
            $tbs->decoded = $tbsDecoded;
        }

        // convert revokedCertificates one entry at a time, discarding each entry's decoded object tree as we go.
        // without this every entry ends up existing twice: once as a decoded Constructed tree and once as an array.
        // this is safe because compile() guarantees that the encoded data is intact, so the entries can be lazily
        // re-decoded (the rules for revokedCertificates are arrays, not callables, so they survive re-decoding)
        $revoked = [];
        $total = count($list);
        try {
            for ($i = 0; $i < $total; $i++) {
                $revoked[] = $list[$i]->toArray($convertPrimitives);
                self::releaseDecoded($list->decoded[$i]);
                unset($list->decoded[$i]);
            }
        } finally {
            $list->decoded = null;
        }

        // put revokedCertificates back in its original position
        $tbsResult = [];
        foreach (array_keys($tbsDecoded) as $key) {
            $tbsResult[$key] = $key === 'revokedCertificates' ? $revoked : $result['tbsCertList'][$key];
        }
        unset($revoked);
        $result['tbsCertList'] = $tbsResult;

        return $result;
    }

    /**
     * Discard the decoded object tree of an element
     *
     * Every child holds a reference to its parent ($child->parent) so simply discarding the top level
     * leaves the parent <-> child cycles to PHP's cycle collector, which is slow and, until it runs,
     * keeps the memory in use. Breaking the back references depth-first lets refcounting free
     * everything immediately. Only call this on elements whose encoded data is intact, so that
     * they can be lazily re-decoded.
     */
    private static function releaseDecoded(Constructed|Choice $el): void
    {
        $children = $el instanceof Choice ? [$el->value] : ($el->decoded ?? []);
        foreach ($children as $child) {
            if ($child instanceof Constructed || $child instanceof Choice) {
                self::releaseDecoded($child);
                $child->parent = null;
            }
        }
        if ($el instanceof Constructed) {
            $el->decoded = null;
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

    /**
     * @param array{binary?: bool, ...} $options
     */
    public function toString(array $options = []): string
    {
        $this->mapOutDNs();
        $this->mapOutExtensions();

        $crl = ASN1::encodeDER($this->crl, Maps\CertificateList::MAP);

        if ($options['binary'] ?? self::$binary) {
            return $crl;
        }

        return "-----BEGIN X509 CRL-----\r\n" . chunk_split(Strings::base64_encode($crl), 64) . '-----END X509 CRL-----';
    }

    public function __toString(): string
    {
        return $this->toString();
    }

    private function mapOutDNs(): void
    {
        $dns = &Arrays::subArray($this->crl, 'tbsCertList/issuer/rdnSequence');
        if (!$dns) {
            return;
        }

        self::mapOutDNsInner($dns);
    }

    private function mapOutExtensions(): void
    {
        $extensions = &Arrays::subArray($this->crl, 'tbsCertList/crlExtensions');
        if ($extensions) {
            self::mapOutExtensionsHelper($extensions);
        }
        $rclist = &Arrays::subArray($this->crl, 'tbsCertList/revokedCertificates');
        if ($rclist) {
            foreach ($rclist as $i => $extension) {
                $extension = &Arrays::subArray($rclist, "$i/crlEntryExtensions");
                if ($extension) {
                    self::mapOutExtensionsHelper($extension);
                }
                unset($extension);
            }
        }
    }

    private function compile(): void
    {
        if (!$this->crl instanceof Constructed) {
            $temp = self::load("$this");
            $this->crl = $temp->crl;
        }
        if ($this->crl->hasEncoded()) {
            return;
        }
        $temp = self::load("$this");
        $this->crl = $temp->crl;
    }

    public function getSignableSection(): string
    {
        $this->compile();
        return $this->crl['tbsCertList']->getEncoded();
    }

    public function setSignature(string $signature): void
    {
        $this->crl['signature'] = new BitString("\0$signature");
    }

    /**
     * Identify signature algorithm from private key
     *
     * @throws UnsupportedAlgorithmException if the algorithm is unsupported
     */
    public function identifySignatureAlgorithm(#[\SensitiveParameter] PrivateKey $key): void
    {
        $algorithm = self::identifySignatureAlgorithmHelper($key);
        $this->crl['tbsCertList']['signature'] = $algorithm;
        $this->crl['signatureAlgorithm'] = $algorithm;
    }

    public function copySigningX509Attributes(X509 $x509): void
    {
        $this->setIssuerDN($x509->getSubjectDN(X509::DN_ARRAY));
        $subjectKeyIdentifier = $x509->getExtension('id-ce-subjectKeyIdentifier')['extnValue'] ?? null;
        if ($subjectKeyIdentifier instanceof OctetString) {
            $this->setAuthorityKeyIdentifier($subjectKeyIdentifier);
        }
    }

    public function setAuthorityKeyIdentifier(string|OctetString $value): void
    {
        if (is_string($value)) {
            $value = new OctetString($value);
        }
        $this->setExtension('id-ce-authorityKeyIdentifier', [
            // these could be set as well, to identify the exact CA certificate, but $issuer (the CA's
            // certificate) would need to be passed in:
            //'authorityCertIssuer' => [
            //    [
            //        'directoryName' => $issuer['tbsCertificate']['issuer']
            //    ]
            //],
            //'authorityCertSerialNumber' => $issuer['tbsCertificate']['serialNumber'],
            'keyIdentifier' => $value,
        ]);
    }

    /**
     * @return list<string>
     */
    public function listExtensions(): array
    {
        if (!isset($this->crl['tbsCertList']['crlExtensions'])) {
            return [];
        }
        $exts = [];
        foreach ($this->crl['tbsCertList']['crlExtensions'] as $ext) {
            $exts[] = (string) $ext['extnId'];
        }
        return $exts;
    }

    /**
     * @return list<string>
     */
    public function listRevokedExtensions(BigInteger|X509 $cert): array
    {
        $r = $this->getRevokedInfo($cert);
        if (!isset($r) || !isset($r['crlEntryExtensions'])) {
            return [];
        }
        $exts = [];
        foreach ($r['crlEntryExtensions'] as $ext) {
            $exts[] = (string) $ext['extnId'];
        }
        return $exts;
    }

    /**
     * Returns the first instance of an extension even if there are multiple instances
     * or null if said extension isn't present
     *
     * @return array{extnId: string, extnValue: BaseType|Element, critical: bool}|null
     */
    public function getExtension(string $name): ?array
    {
        $this->compile();
        if (!isset($this->crl['tbsCertList']['crlExtensions'])) {
            return null;
        }
        foreach ($this->crl['tbsCertList']['crlExtensions'] as $ext) {
            if (self::extensionMatch($name, $ext['extnId'])) {
                return [
                    'extnId' => $name,
                    'extnValue' => $ext['extnValue'],
                    'critical' => is_bool($ext['critical']) ? $ext['critical'] : $ext['critical']->value
                ];
            }
        }
        return null;
    }

    // returns the first instance of an extension even if there are multiple instances
    // or null if said extension isn't present
    /**
     * @return array{extnId: OID, extnValue: BaseType|Element|array<int|string, mixed>, critical: bool}|null
     */
    public function getRevokedExtension(BigInteger|X509 $cert, string $name): ?array
    {
        $this->compile();
        $r = $this->getRevokedInfo($cert);
        if (!isset($r) || !isset($r['crlEntryExtensions'])) {
            return null;
        }
        foreach ($r['crlEntryExtensions'] as $ext) {
            if (self::extensionMatch($name, $ext['extnId'])) {
                return [
                    'extnId' => $ext['extnId'],
                    'extnValue' => $ext['extnValue'],
                    'critical' => is_bool($ext['critical']) ? $ext['critical'] : $ext['critical']->value
                ];
            }
        }
        return null;
    }

    public function hasExtension(string $name): bool
    {
        if (!isset($this->crl['tbsCertList']['crlExtensions'])) {
            return false;
        }
        foreach ($this->crl['tbsCertList']['crlExtensions'] as $ext) {
            if ("$ext[extnId]" == $name) {
                return true;
            }
        }
        return false;
    }

    public function hasRevokedExtension(BigInteger|X509 $cert, string $name): bool
    {
        $r = $this->getRevokedInfo($cert);
        if (!isset($r) || !isset($r['crlEntryExtensions'])) {
            return false;
        }
        foreach ($r['crlEntryExtensions'] as $ext) {
            if ("$ext[extnId]" == $name) {
                return true;
            }
        }
        return false;
    }

    public function removeExtension(string $name): void
    {
        if (!isset($this->crl['tbsCertList']['crlExtensions'])) {
            return;
        }
        foreach ($this->crl['tbsCertList']['crlExtensions'] as $i => $ext) {
            if ("$ext[extnId]" == $name) {
                unset($this->crl['tbsCertList']['crlExtensions'][$i]);
            }
        }
    }

    public function removeRevokedExtension(BigInteger|X509 $cert, string $name): void
    {
        $idx = $this->getRevokedIndex($cert);
        if (!isset($idx)) {
            return;
        }
        $revoked = &$this->crl['tbsCertList']['revokedCertificates'][$idx];
        if (!isset($revoked['crlEntryExtensions'])) {
            return;
        }
        foreach ($revoked['crlEntryExtensions'] as $i => $ext) {
            if ("$ext[extnId]" == $name) {
                unset($revoked['crlEntryExtensions'][$i]);
            }
        }
    }

    // $value could be array|Constructed|Element|BaseType|int|float|bool|string|null
    // and by array that means any of the non-array types in any combination. eg.
    // [Constructed, int] would be sufficient as would [array, BaseType]
    public function setExtension(string $name, mixed $value, ?bool $critical = null): void
    {
        $origCritical = $critical;
        $critical ??= self::getExtensionCriticalValue($name);
        if (isset($this->crl['tbsCertList']['crlExtensions'])) {
            foreach ($this->crl['tbsCertList']['crlExtensions'] as $i => $ext) {
                $ext = &$this->crl['tbsCertList']['crlExtensions'][$i];
                if ("$ext[extnId]" == $name) {
                    $ext['extnValue'] = $value;
                    if (isset($origCritical)) {
                        $ext['critical'] = $origCritical;
                    }
                    return;
                }
                unset($ext);
            }
        } else {
            $this->crl['tbsCertList']['crlExtensions'] = [];
        }

        $this->crl['tbsCertList']['crlExtensions'][] = [
            'extnId' => $name,
            'critical' => $critical,
            'extnValue' => $value,
        ];
    }

    // $value could be array|Constructed|Element|BaseType|int|float|bool|string|null
    // and by array that means any of the non-array types in any combination. eg.
    // [Constructed, int] would be sufficient as would [array, BaseType]
    // if $cert doesn't exist in the CRL this will *not* add it. if you want to revoke
    // a new cert call revoke().
    // if an extension is present multiple times only the first instance will be updated
    public function setRevokedExtension(BigInteger|X509 $cert, string $name, mixed $value, ?bool $critical = null): void
    {
        $idx = $this->getRevokedIndex($cert);
        if (!isset($idx)) {
            return;
        }
        $origCritical = $critical;
        $critical ??= self::getExtensionCriticalValue($name);
        $revoked = &$this->crl['tbsCertList']['revokedCertificates'][$idx];
        if (!isset($revoked['crlEntryExtensions'])) {
            $revoked['crlEntryExtensions'][] = [
                'extnId' => $name,
                'critical' => $critical,
                'extnValue' => $value,
            ];
            return;
        }
        foreach ($revoked['crlEntryExtensions'] as $i => $ext) {
            $ext = &$revoked['crlEntryExtensions'][$i];
            if ("$ext[extnId]" == $name) {
                $ext['extnValue'] = $value;
                if (isset($origCritical)) {
                    $ext['critical'] = $origCritical;
                }
                return;
            }
        }
        unset($ext);
        $revoked['crlEntryExtensions'][] = [
            'extnId' => $name,
            'critical' => $critical,
            'extnValue' => $value,
        ];
    }

    public function count(): int
    {
        return is_array($this->crl) ? count($this->crl) : $this->crl->count();
    }

    public function rewind(): void
    {
        $this->compile();
        $this->crl->rewind();
    }

    public function current(): mixed
    {
        $this->compile();
        return $this->crl->current();
    }

    public function key(): mixed
    {
        $this->compile();
        return $this->crl->key();
    }

    public function next(): void
    {
        $this->compile();
        $this->crl->next();
    }

    public function valid(): bool
    {
        $this->compile();
        return $this->crl->valid();
    }

    /**
     * Validate a signature
     *
     * Returns true if the signature is verified, false if it is not correct or on error
     *
     * The behavior of this function is inspired by {@link http://php.net/openssl-verify openssl_verify}.
     */
    public function validateSignature(): bool
    {
        $CAs = X509::getCAs();
        foreach ($CAs as $ca) {
            if ($ca->isIssuerOf($this)) {
                $signingCert = $ca;
                break;
            }
        }
        if (!isset($signingCert)) {
            return false;
        }
        $this->compile();
        return self::validateSignatureHelper(
            $signingCert->getPublicKey(),
            $this->crl['signatureAlgorithm']['algorithm'],
            $this->crl['signature'],
            $this->crl['tbsCertList']->getEncoded()
        );
    }

    public function getEncoded(): string
    {
        $this->compile();
        return $this->crl->getEncoded();
    }

    public function enableHideFullDecode(): void
    {
        $this->hideFullDecode = true;
    }
}
