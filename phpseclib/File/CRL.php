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
use phpseclib4\Exception\{InvalidArgumentException, UnexpectedValueException, UnsupportedAlgorithmException};
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Maps\CRLReason;
use phpseclib4\File\ASN1\Types\{BaseType, BitString, Boolean, Choice, OctetString, OID};
use phpseclib4\File\Common\{NonExpandableStructure, Signable, ValidationError, ValidationErrorReason};
use phpseclib4\File\Common\Traits\{ASN1Signature, DN, Extension};
use phpseclib4\Math\BigInteger;

use function array_diff_key;
use function array_keys;
use function array_values;
use function chunk_split;
use function count;
use function implode;
use function date_default_timezone_get;
use function is_bool;
use function is_string;
use function strtolower;

/**
 * Pure-PHP CRL Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class CRL extends NonExpandableStructure implements Signable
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
     * Binary key flag
     */
    private static bool $binary = false;

    /**
     * Why the last validateSignature() call returned false
     */
    private ?ValidationError $validationError = null;

    /**
     * The critical extensions that validateSignature() accepts
     *
     * "If a CRL contains a critical extension that the application cannot process, then the application MUST NOT
     *  use that CRL to determine the status of certificates."
     *
     *  -- https://www.rfc-editor.org/rfc/rfc5280#section-5.2
     *
     * The same goes for CRL entry extensions, per https://www.rfc-editor.org/rfc/rfc5280#section-5.3
     *
     * What's missing are the extensions that change what the CRL covers in ways that phpseclib doesn't support:
     * id-ce-deltaCRLIndicator (a delta CRL only lists what's changed since a complete CRL) and id-ce-certificateIssuer
     * (an entry can be for a certificate issued by another CA). id-ce-issuingDistributionPoint is processed, by
     * covers(), unless it limits the CRL to some revocation reasons, makes it an indirect CRL or limits it to
     * attribute certificates. See isSupportedIssuingDistributionPoint()
     */
    private const HANDLED_CRITICAL_EXTENSIONS = [
        'id-ce-authorityKeyIdentifier',
        'id-ce-cRLNumber',
        'id-ce-cRLReasons',
        'id-ce-invalidityDate',
        'id-ce-issuerAltName',
    ];

    /**
     * Critical extensions that the application handles itself, keyed by OID
     *
     * @var array<string, true>
     */
    private static array $handledCriticalExtensions = [];

    /**
     * Makes validateSignature() accept CRLs with this critical extension, or with entries that have it
     *
     * Use this for an extension that phpseclib doesn't process but that the application checks itself
     *
     * @param string $name an OID or the name of one, eg. id-ce-issuingDistributionPoint
     */
    public static function addHandledCriticalExtension(string $name): void
    {
        self::$handledCriticalExtensions[ASN1::getOIDFromName($name)] = true;
    }

    public static function removeHandledCriticalExtension(string $name): void
    {
        unset(self::$handledCriticalExtensions[ASN1::getOIDFromName($name)]);
    }

    /**
     * Returns the critical extensions of this CRL and of its entries that validateSignature() rejects it for
     *
     * @return list<string> the names of the extensions, or their OIDs if they don't have names
     */
    public function getUnhandledCriticalExtensions(): array
    {
        $unhandled = [];
        foreach ($this->getExtensionLists() as $key => $extensions) {
            $names = self::getUnhandledCriticalExtensionsHelper(
                $extensions,
                $this->getProcessedExtensions($key),
                self::$handledCriticalExtensions
            );
            foreach ($names as $name) {
                $unhandled[$name] = true;
            }
        }
        return array_keys($unhandled);
    }

    /**
     * Returns the names of the extensions that phpseclib processes
     *
     * @param int|string $key 'crl' for the extensions of the CRL or the index of an entry
     * @return list<string>
     */
    private function getProcessedExtensions(int|string $key): array
    {
        $processed = self::HANDLED_CRITICAL_EXTENSIONS;
        if ($key === 'crl') {
            $idp = $this->getExtension('id-ce-issuingDistributionPoint');
            if (isset($idp) && self::isSupportedIssuingDistributionPoint($idp['extnValue'])) {
                $processed[] = 'id-ce-issuingDistributionPoint';
            }
        }
        return $processed;
    }

    /**
     * Tests whether or not covers() can process an issuing distribution point extension
     *
     * A CRL that only lists some revocation reasons doesn't say whether a certificate was revoked for another
     * reason, an indirect CRL can have entries for certificates that other CAs issued and CRLs for attribute
     * certificates don't apply to X.509 certificates. A distribution point that's named relative to the CRL issuer
     * isn't supported either
     */
    private static function isSupportedIssuingDistributionPoint(mixed $idp): bool
    {
        if (!$idp instanceof Constructed) {
            return false;
        }
        return match (true) {
            isset($idp['onlySomeReasons']),
            self::isTrue($idp['indirectCRL'] ?? false),
            self::isTrue($idp['onlyContainsAttributeCerts'] ?? false),
            isset($idp['distributionPoint']) && !isset($idp['distributionPoint']['fullName']) => false,
            default => true,
        };
    }

    private static function isTrue(mixed $value): bool
    {
        return $value instanceof Boolean ? $value->value : (bool) $value;
    }

    /**
     * Tests whether or not this CRL covers a certificate, ie. whether or not it can say if the certificate is revoked
     *
     * The CRL and the certificate have to have the same issuer. If the CRL has an issuing distribution point
     * extension (https://www.rfc-editor.org/rfc/rfc5280#section-5.2.5) the certificate has to be the kind of
     * certificate that the CRL is limited to (end entity or CA) and, if the extension names a distribution point,
     * one of the distribution points in the certificate's CRL distribution points extension has to have one of the
     * same names (https://www.rfc-editor.org/rfc/rfc5280#section-6.3.3)
     *
     * Neither the CRL's signature nor its dates are checked. validateSignature() does the former
     */
    public function covers(X509 $cert): bool
    {
        $format = X509::isStrictDNComparisonEnabled() ? self::DN_ASN1 : self::DN_CANON;
        if ($this->getIssuerDN($format) !== $cert->getIssuerDN($format)) {
            return false;
        }
        $idp = $this->getExtension('id-ce-issuingDistributionPoint');
        if (!isset($idp)) {
            return true;
        }
        $idp = $idp['extnValue'];
        if (!self::isSupportedIssuingDistributionPoint($idp)) {
            return false;
        }

        $basicConstraints = $cert->getExtension('id-ce-basicConstraints');
        $isCA = isset($basicConstraints) && $basicConstraints['extnValue'] instanceof Constructed && self::isTrue($basicConstraints['extnValue']['cA'] ?? false);
        switch (true) {
            case self::isTrue($idp['onlyContainsUserCerts'] ?? false) && $isCA:
            case self::isTrue($idp['onlyContainsCACerts'] ?? false) && !$isCA:
                return false;
        }

        if (!isset($idp['distributionPoint'])) {
            return true;
        }
        $names = [];
        foreach ($idp['distributionPoint']['fullName'] as $name) {
            $key = self::getGeneralNameKey($name);
            if (isset($key)) {
                $names[$key] = true;
            }
        }
        $points = $cert->getExtension('id-ce-cRLDistributionPoints');
        if (!isset($points) || !$points['extnValue'] instanceof Constructed) {
            return false;
        }
        foreach ($points['extnValue'] as $point) {
            // a distribution point with a cRLIssuer is for an indirect CRL
            if (isset($point['cRLIssuer']) || !isset($point['distributionPoint']['fullName'])) {
                continue;
            }
            foreach ($point['distributionPoint']['fullName'] as $name) {
                $key = self::getGeneralNameKey($name);
                if (isset($key, $names[$key])) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Returns a string that two GeneralNames have in common if they're the same name
     *
     * Returns null for a name that couldn't be decoded, so that it doesn't match anything
     */
    private static function getGeneralNameKey(mixed $name): ?string
    {
        if (!$name instanceof Choice) {
            return null;
        }
        if ($name->index === 'directoryName') {
            return 'directoryName:' . self::formatDN($name->value, X509::isStrictDNComparisonEnabled() ? self::DN_ASN1 : self::DN_CANON);
        }
        return $name->value instanceof BaseType ? $name->index . ':' . $name->value->getEncoded() : null;
    }

    /**
     * Drops the decoded contents of an entry, so that the entries of a large CRL don't all stay decoded
     *
     * An entry that's been changed has no encoding to be decoded from again, so it's kept as it is
     */
    private static function releaseEntry(mixed $entry): void
    {
        if ($entry instanceof Constructed && $entry->hasEncoded()) {
            unset($entry->decoded);
        }
    }

    /**
     * Yields the extensions of the CRL and then those of each of its entries
     *
     * Like getRevokedIndex(), each entry's decoded contents are dropped once it's been looked at, so that the
     * entries of a large CRL don't all stay decoded
     *
     * @return \Generator<int|string, mixed> the extensions of the CRL are keyed by 'crl' and those of an entry by its index
     */
    private function getExtensionLists(): \Generator
    {
        $this->compile();
        if (isset($this->constructed['tbsCertList']['crlExtensions'])) {
            yield 'crl' => $this->constructed['tbsCertList']['crlExtensions'];
        }
        if (!isset($this->constructed['tbsCertList']['revokedCertificates'])) {
            return;
        }
        $list = &$this->constructed['tbsCertList']['revokedCertificates'];
        $total = count($list);
        for ($i = 0; $i < $total; $i++) {
            if (isset($list[$i]['crlEntryExtensions'])) {
                yield $i => $list[$i]['crlEntryExtensions'];
            }
            self::releaseEntry($list[$i]);
        }
    }

    public function __construct()
    {
        ASN1::loadOIDs('X509');

        $date = new \DateTimeImmutable('now', new \DateTimeZone(@date_default_timezone_get()));

        $this->constructed = [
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
        $new->constructed = is_string($crl) ? self::loadString($crl, $mode) : $crl;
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
        return self::hasDNPropsInternal($this->constructed['tbsCertList']['issuer'], $propName);
    }

    /**
     * @return list<BaseType|Element|array<mixed>>
     */
    public function getIssuerDNProps(string $propName): array
    {
        $this->decodeElementDN('issuer');
        return self::retrieveDNProps($this->constructed['tbsCertList']['issuer'], $propName);
    }

    /**
     * @return ($format is self::DN_ARRAY ? array{rdnSequence: array<int, mixed>} : (
     *     $format is self::DN_OPENSSL ? array<string, string|BaseType|list<string|BaseType>> : string
     * ))
     */
    public function getIssuerDN(int $format = self::DN_STRING): array|string
    {
        $this->decodeElementDN('issuer');
        return self::formatDN($this->constructed['tbsCertList']['issuer'], $format);
    }

    /**
     * @param array<string, mixed>|string|Element $props
     */
    public function setIssuerDN(array|string|Element $props): void
    {
        self::setDNInternal($this->constructed['tbsCertList']['issuer'], $props);
    }

    public function resetIssuerDN(): void
    {
        self::setDNInternal($this->constructed['tbsCertList']['issuer'], []);
    }

    /**
     * A DN that was set to an Element is decoded the way any other Element is: by encoding and reloading
     */
    private function decodeElementDN(string $which): void
    {
        if ($this->constructed['tbsCertList'][$which] instanceof Element) {
            $this->compile();
        }
    }

    /**
     * Tests whether or not a certificate is revoked
     *
     * When given a certificate, the CRL has to cover it (see covers()), since a CRL that doesn't, eg. one CRL of
     * several that a CA splits its revoked certificates between, can't say that the certificate isn't revoked.
     * When given a serial number that's up to you
     *
     * @throws InvalidArgumentException if the CRL doesn't cover the certificate
     */
    public function isRevoked(BigInteger|X509 $sn): bool
    {
        if ($sn instanceof X509 && !$this->covers($sn)) {
            throw new InvalidArgumentException("The CRL doesn't cover the certificate");
        }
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
        return isset($idx) ? $this->constructed['tbsCertList']['revokedCertificates'][$idx]->toArray() : null;
    }

    public function getRevokedIndex(BigInteger|X509 $sn): ?int
    {
        if ($sn instanceof X509) {
            $sn = $sn['tbsCertificate']['serialNumber'];
        }
        if (!isset($this->constructed['tbsCertList']['revokedCertificates'])) {
            return null;
        }
        $list = &$this->constructed['tbsCertList']['revokedCertificates'];
        $total = count($list);
        for ($i = 0; $i < $total; $i++) {
            if ($list[$i]['userCertificate']->equals($sn)) {
                self::releaseEntry($list[$i]);
                return $i;
            }
            self::releaseEntry($list[$i]);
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
        if (!isset($this->constructed['tbsCertList']['revokedCertificates'])) {
            return $result;
        }
        $list = &$this->constructed['tbsCertList']['revokedCertificates'];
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
            self::releaseEntry($list[$i]);
        }
        return $result;
    }

    public function numRevoked(): int
    {
        if (!isset($this->constructed['tbsCertList']['revokedCertificates'])) {
            return 0;
        }
        return count($this->constructed['tbsCertList']['revokedCertificates']);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getRevokedByIndex(int $idx): ?array
    {
        $this->compile();
        if (!isset($this->constructed['tbsCertList']['revokedCertificates'][$idx])) {
            return null;
        }
        return $this->constructed['tbsCertList']['revokedCertificates'][$idx]->toArray();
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

        $this->constructed['tbsCertList']['revokedCertificates'][] = $temp;
    }

    // returns true if the cert you're trying to revoke is in the cert
    // and false if it's not
    public function unrevoke(BigInteger|X509 $cert): bool
    {
        $idx = $this->getRevokedIndex($cert);
        if (!isset($idx)) {
            return false;
        }
        $list = &$this->constructed['tbsCertList']['revokedCertificates'];
        unset($list[$idx]);
        if (!count($list)) {
            unset($this->constructed['tbsCertList']['revokedCertificates']);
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

    public function setThisDate(\DateTimeInterface|string $date): void
    {
        $this->constructed['tbsCertList']['thisUpdate'] = ASN1::formatTime($date);
    }

    public function setNextDate(\DateTimeInterface|string $date): void
    {
        $this->constructed['tbsCertList']['nextUpdate'] = ASN1::formatTime($date);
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

        $tbs = $this->constructed['tbsCertList'];
        if (!isset($tbs['revokedCertificates'])) {
            return $this->constructed->toArray($convertPrimitives);
        }
        $list = $tbs['revokedCertificates'];

        // convert everything except revokedCertificates the normal way.
        // modifying $tbs->decoded directly (vs offsetUnset) doesn't invalidate the encoded cache
        $tbsDecoded = $tbs->decoded;
        $tbs->decoded = array_diff_key($tbsDecoded, ['revokedCertificates' => true]);
        try {
            $result = $this->constructed->toArray($convertPrimitives);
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

        $crl = ASN1::encodeDER($this->constructed, Maps\CertificateList::MAP);

        if ($options['binary'] ?? self::$binary) {
            return $crl;
        }

        return "-----BEGIN X509 CRL-----\r\n" . chunk_split(Strings::base64_encode($crl), 64) . '-----END X509 CRL-----';
    }

    private function mapOutDNs(): void
    {
        $dns = &Arrays::subArray($this->constructed, 'tbsCertList/issuer/rdnSequence');
        if (!$dns) {
            return;
        }

        self::mapOutDNsInner($dns);
    }

    private function mapOutExtensions(): void
    {
        $extensions = &Arrays::subArray($this->constructed, 'tbsCertList/crlExtensions');
        if ($extensions) {
            self::mapOutExtensionsHelper($extensions);
        }
        $rclist = &Arrays::subArray($this->constructed, 'tbsCertList/revokedCertificates');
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

    public function getSignableSection(): string
    {
        $this->compile();
        return $this->constructed['tbsCertList']->getEncoded();
    }

    public function setSignature(string $signature): void
    {
        $this->constructed['signature'] = new BitString("\0$signature");
    }

    /**
     * Identify signature algorithm from private key
     *
     * @throws UnsupportedAlgorithmException if the algorithm is unsupported
     */
    public function identifySignatureAlgorithm(#[\SensitiveParameter] PrivateKey $key): void
    {
        $algorithm = self::identifySignatureAlgorithmHelper($key);
        $this->constructed['tbsCertList']['signature'] = $algorithm;
        $this->constructed['signatureAlgorithm'] = $algorithm;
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
        if (!isset($this->constructed['tbsCertList']['crlExtensions'])) {
            return [];
        }
        $exts = [];
        foreach ($this->constructed['tbsCertList']['crlExtensions'] as $ext) {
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
        if (!isset($this->constructed['tbsCertList']['crlExtensions'])) {
            return null;
        }
        foreach ($this->constructed['tbsCertList']['crlExtensions'] as $ext) {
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
        if (!isset($this->constructed['tbsCertList']['crlExtensions'])) {
            return false;
        }
        foreach ($this->constructed['tbsCertList']['crlExtensions'] as $ext) {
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
        if (!isset($this->constructed['tbsCertList']['crlExtensions'])) {
            return;
        }
        foreach ($this->constructed['tbsCertList']['crlExtensions'] as $i => $ext) {
            if ("$ext[extnId]" == $name) {
                unset($this->constructed['tbsCertList']['crlExtensions'][$i]);
            }
        }
    }

    public function removeRevokedExtension(BigInteger|X509 $cert, string $name): void
    {
        $idx = $this->getRevokedIndex($cert);
        if (!isset($idx)) {
            return;
        }
        $revoked = &$this->constructed['tbsCertList']['revokedCertificates'][$idx];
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
        if (isset($this->constructed['tbsCertList']['crlExtensions'])) {
            foreach ($this->constructed['tbsCertList']['crlExtensions'] as $i => $ext) {
                $ext = &$this->constructed['tbsCertList']['crlExtensions'][$i];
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
            $this->constructed['tbsCertList']['crlExtensions'] = [];
        }

        $this->constructed['tbsCertList']['crlExtensions'][] = [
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
        $revoked = &$this->constructed['tbsCertList']['revokedCertificates'][$idx];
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

    /**
     * Returns true if the signature is verified, false if it is not correct or on error
     *
     * The behavior of this function is inspired by {@link http://php.net/openssl-verify openssl_verify}.
     */
    public function validateSignature(): bool
    {
        $this->validationError = null;
        $CAs = X509::getCAs();
        foreach ($CAs as $ca) {
            if ($ca->isIssuerOf($this)) {
                $signingCert = $ca;
                break;
            }
        }
        if (!isset($signingCert)) {
            return $this->fail(ValidationErrorReason::IssuerNotFound);
        }
        $this->compile();
        // the signature is checked first so that the entries of a CRL that the CA didn't sign aren't decoded
        $signatureResult = self::validateSignatureHelper(
            $signingCert->getPublicKey(),
            $this->constructed['signatureAlgorithm']['algorithm'],
            $this->constructed['signature'],
            $this->constructed['tbsCertList']->getEncoded()
        );
        if (!$signatureResult) {
            return $this->fail(ValidationErrorReason::InvalidSignature);
        }
        foreach ($this->getExtensionLists() as $key => $extensions) {
            $where = $key === 'crl' ? '' : " (in revokedCertificates entry $key)";
            $duplicate = self::getDuplicateExtension($extensions);
            if (isset($duplicate)) {
                return $this->fail(ValidationErrorReason::DuplicateExtension, $duplicate . $where);
            }
            $unhandled = self::getUnhandledCriticalExtensionsHelper(
                $extensions,
                $this->getProcessedExtensions($key),
                self::$handledCriticalExtensions
            );
            if (count($unhandled)) {
                return $this->fail(ValidationErrorReason::UnhandledCriticalExtension, implode(', ', $unhandled) . $where);
            }
        }
        return true;
    }

    /**
     * Returns why the last validateSignature() call returned false
     *
     * Returns null if it returned true, if it threw an exception (eg. because of an unsupported signature
     * algorithm) or if it hasn't been called. The depth is always 0
     *
     * validateSignature() changes what this returns
     *
     * @phpstan-impure
     */
    public function getValidationError(): ?ValidationError
    {
        return $this->validationError;
    }

    /**
     * Records why validation failed and returns false
     */
    private function fail(ValidationErrorReason $reason, ?string $detail = null): bool
    {
        $this->validationError = new ValidationError($reason, 0, $detail);
        return false;
    }
}
