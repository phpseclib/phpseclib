<?php

/**
 * Pure-PHP X.509 Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode X.509 certificates.
 *
 * The extensions are from {@link http://tools.ietf.org/html/rfc5280 RFC5280} and
 * {@link http://web.archive.org/web/19961027104704/http://www3.netscape.com/eng/security/cert-exts.html Netscape Certificate Extensions}.
 *
 * Note that loading an X.509 certificate and resaving it may invalidate the signature.  The reason being that the signature is based on a
 * portion of the certificate that contains optional parameters with default values.  ie. if the parameter isn't there the default value is
 * used.  Problem is, if the parameter is there and it just so happens to have the default value there are two ways that that parameter can
 * be encoded.  It can be encoded explicitly or left out all together.  This would effect the signature value and thus may invalidate the
 * the certificate all together unless the certificate is re-signed.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2012-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File;

use phpseclib4\Common\Functions\{Arrays, Strings};
use phpseclib4\Crypt\Common\{AsymmetricKey, PublicKey, PrivateKey};
use phpseclib4\Crypt\{EC, Hash, PublicKeyLoader, RSA};
use phpseclib4\Exception\{
    BadConfigurationException,
    BadMethodCallException,
    InvalidArgumentException,
    InvalidStateException,
    NoKeyLoadedException,
    UnexpectedValueException,
    UnsupportedAlgorithmException
};
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Types\{
    BaseString,
    BaseType,
    BitString,
    Boolean,
    Choice,
    GeneralizedTime,
    OID,
    OctetString
};
use phpseclib4\File\Common\{NonExpandableStructure, Signable, ValidationError, ValidationErrorReason};
use phpseclib4\File\Common\Traits\{ASN1Signature, DN, Extension};
use phpseclib4\Math\BigInteger;

use function array_merge;
use function array_shift;
use function array_unique;
use function array_unshift;
use function array_values;
use function base64_decode;
use function bin2hex;
use function base64_encode;
use function chr;
use function chunk_split;
use function count;
use function date_default_timezone_get;
use function dns_get_record;
use function end;
use function feof;
use function filter_var;
use function fread;
use function fsockopen;
use function function_exists;
use function fwrite;
use function gzencode;
use function hrtime;
use function implode;
use function in_array;
use function inet_ntop;
use function inet_pton;
use function is_array;
use function is_bool;
use function is_string;
use function min;
use function ord;
use function parse_url;
use function preg_match;
use function preg_replace;
use function random_bytes;
use function rawurldecode;
use function rtrim;
use function str_contains;
use function str_ends_with;
use function str_repeat;
use function str_replace;
use function str_starts_with;
use function strcasecmp;
use function stream_get_meta_data;
use function stream_set_timeout;
use function strlen;
use function strpos;
use function strtolower;
use function substr;
use function substr_count;

/**
 * Pure-PHP X.509 Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class X509 extends NonExpandableStructure implements Signable
{
    use Extension;
    use DN;
    use ASN1Signature;

    /**
     * Return internal array representation
     *
     * @see self::getDN()
     */
    public const DN_ARRAY = 0;
    /**
     * Return string
     *
     * @see self::getDN()
     */
    public const DN_STRING = 1;
    /**
     * Return ASN.1 name string
     *
     * @see self::getDN()
     */
    public const DN_ASN1 = 2;
    /**
     * Return OpenSSL compatible array
     *
     * @see self::getDN()
     */
    public const DN_OPENSSL = 3;
    /**
     * Return canonical ASN.1 RDNs string
     *
     * @see self::getDN()
     */
    public const DN_CANON = 4;
    /**
     * Return name hash for file indexing
     *
     * @see self::getDN()
     */
    public const DN_HASH = 5;

    /**
     * The largest a decompressed logotype image can be, in bytes
     *
     * RFC 9399 doesn't set a limit but BIMI, which is what logotype certificates are mostly used for, limits SVG
     * logos to 32 KB, per https://bimigroup.org/creating-bimi-svg-logo-files/, so 1 MB leaves plenty of room
     */
    private const MAX_LOGO_SIZE = 1024 * 1024;

    private static bool $strictDNComparison = true;
    public ?self $issuer = null;
    private static \DateTimeInterface|string|null $targetValidationDate = 'now';
    private static bool $checkKeyUsage = true;
    private static bool $checkBasicConstraints = true;
    private static bool $checkNameConstraints = true;

    /**
     * The critical extensions that validateSignature() accepts
     *
     * "A certificate-using system MUST reject the certificate if it encounters a critical extension it does not
     *  recognize or a critical extension that contains information that it cannot process."
     *
     *  -- https://www.rfc-editor.org/rfc/rfc5280#section-4.2
     *
     * validateSignature() enforces basic constraints, name constraints and the key usage of issuers and uses the key
     * identifiers to find the issuer. validateURL() uses the subject alternative name. What the certificate itself
     * may be used for (ie. its key usage and extended key usage) depends on what the application is using it for
     * so checking that is up to the application.
     */
    private const HANDLED_CRITICAL_EXTENSIONS = [
        'id-ce-authorityKeyIdentifier',
        'id-ce-basicConstraints',
        'id-ce-extKeyUsage',
        'id-ce-keyUsage',
        'id-ce-nameConstraints',
        'id-ce-subjectAltName',
        'id-ce-subjectKeyIdentifier',
    ];

    /**
     * Critical extensions that the application handles itself, keyed by OID
     *
     * @var array<string, true>
     */
    private static array $handledCriticalExtensions = [];

    private int $caSeq;
    private bool $isCA = false;

    /**
     * Why the last validateSignature() call returned false
     */
    private ?ValidationError $validationError = null;

    /**
     * Recursion Limit
     */
    private static int $recur_limit = 5;

    /**
     * The certificate authorities
     *
     * @var list<X509>
     */
    private static array $CAs = [];

    /**
     * Issuers downloaded via the authority info access extension, keyed by URL
     *
     * These aren't trust anchors: they're validated again every time they're used, so that expiry,
     * revocation and the current settings are taken into account, but they needn't be downloaded
     * or decoded again
     *
     * @var array<string, X509>
     */
    private static array $fetchedIssuers = [];

    /**
     * The most issuers that'll be kept in self::$fetchedIssuers
     *
     * The URLs come from the certs being validated so without a limit the cache could grow for as long
     * as the process runs
     */
    private const MAX_FETCHED_ISSUERS = 100;

    /**
     * Binary key flag
     */
    private static bool $binary = false;

    /**
     * @var array<string, array{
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
     * }>
     */
    private static array $extensions = [];

    private static \Closure $inCRLFunction;

    private static ?\Closure $urlFetchCallback = null;

    private static int|float $urlFetchConnectTimeout = 5;

    private static int|float $urlFetchTimeout = 10;

    private static int $urlFetchMaxSize = 65536;

    private static ?float $urlFetchDeadline = null;

    public function __construct(PublicKey|CSR|null $cert = null)
    {
        if (!isset(self::$inCRLFunction)) {
            // ideally CRLs, which can sometimes be several megabytes in size, would be cached for some period
            // of time, however, phpseclib, making no assumptions on the underlying filesystem, doesn't
            // really have a mechanism to do this. if you want to save CRLs to some sort of DB then you can
            // replace this function with one that'll cache to the DB and pull from the DB when appropriate
            self::$inCRLFunction = static fn (string $url, BigInteger $serial): bool => false;
        }

        self::$urlFetchCallback ??= static fn (string $host, string $ip, int $port, string $scheme): bool => false;

        ASN1::loadOIDs('X509');

        $startDate = new \DateTimeImmutable('now', new \DateTimeZone(@date_default_timezone_get()));
        $endDate = new \DateTimeImmutable('+1 year', new \DateTimeZone(@date_default_timezone_get()));

        /*
          "The serial number MUST be a positive integer"
          "Conforming CAs MUST NOT use serialNumber values longer than 20 octets."
           -- https://tools.ietf.org/html/rfc5280#section-4.1.2.2

          for the integer to be positive the leading bit needs to be 0 hence the
          application of a bitmap
        */
        $serialNumber = new BigInteger(random_bytes(20) & ("\x7F" . str_repeat("\xFF", 19)), 256);

        $this->constructed = [
            'tbsCertificate' => [
                'version' => 'v3',
                'serialNumber' => $serialNumber,
                'signature' => [
                    'algorithm' => '0.0',
                ],
                'issuer' => ['rdnSequence' => []],
                'validity' => [
                    'notBefore' => ASN1::formatTime($startDate),
                    'notAfter' => ASN1::formatTime($endDate),
                ],
                'subject' => ['rdnSequence' => []],
                'subjectPublicKeyInfo' => [
                    'algorithm' => ['algorithm' => '0.0'],
                    'subjectPublicKey' => "\0",
                ],
            ],
            'signatureAlgorithm' => [
                'algorithm' => '0.0',
            ],
            'signature' => "\0",
        ];

        if ($cert instanceof PublicKey) {
            $this->setPublicKey($cert);
        }

        if ($cert instanceof CSR) {
            $this->setPublicKey($cert->getPublicKey());
            $this->setSubjectDN($cert->getSubjectDN());
            $exts = array_unique($cert->listExtensions());
            foreach ($exts as $name) {
                $ext = $cert->getExtension($name);
                $this->setExtension($name, $ext['extnValue'], $ext['critical']);
            }
        }
    }

    // if you're going to pass an array or a Constructed object to this there's no real way to validate it so you may get random exceptions
    // $mode is only used if you're loading a string
    /**
     * @param string|array<string, mixed>|Constructed $cert
     */
    public static function load(string|array|Constructed $cert, int $mode = ASN1::FORMAT_AUTO_DETECT): X509
    {
        $x509 = new self();
        $x509->constructed = is_string($cert) ? self::loadString($cert, $mode) : $cert;
        return $x509;
    }

    /**
     * @param string|array<string, mixed>|Constructed|X509 $cert
     */
    public static function addCA(string|array|Constructed|X509 $cert, int $mode = ASN1::FORMAT_AUTO_DETECT): void
    {
        $x509 = new self();
        $x509->constructed = match (true) {
            is_string($cert) => self::loadString($cert, $mode),
            $cert instanceof X509 => $cert->constructed,
            default => $cert,
        };
        $x509->isCA = true;
        self::$CAs[] = $x509;
    }

    public static function clearCAStore(): void
    {
        self::$CAs = [];
        self::$fetchedIssuers = [];
    }

    /**
     * @return list<X509>
     */
    public static function getCAs(): array
    {
        return self::$CAs;
    }

    // this is the default behavior
    public static function strictDNComparison(): void
    {
        self::$strictDNComparison = true;
    }

    // what if you have two strings that have the same value but are of different types? eg. UTF8String vs PrintableString.
    // should those match? with strict DN comparison they wouldn't. with loose DN comparison they would.
    public static function looseDNComparison(): void
    {
        self::$strictDNComparison = false;
    }

    public static function isStrictDNComparisonEnabled(): bool
    {
        return self::$strictDNComparison;
    }

    public static function checkKeyUsage(): void
    {
        self::$checkKeyUsage = true;
    }

    public static function ignoreKeyUsage(): void
    {
        self::$checkKeyUsage = false;
    }

    public static function isCheckKeyUsageEnabled(): bool
    {
        return self::$checkKeyUsage;
    }

    public static function checkBasicConstraints(): void
    {
        self::$checkBasicConstraints = true;
    }

    public static function ignoreBasicConstraints(): void
    {
        self::$checkBasicConstraints = false;
    }

    public static function isCheckBasicConstraintsEnabled(): bool
    {
        return self::$checkBasicConstraints;
    }

    public static function checkNameConstraints(): void
    {
        self::$checkNameConstraints = true;
    }

    public static function ignoreNameConstraints(): void
    {
        self::$checkNameConstraints = false;
    }

    public static function isCheckNameConstraintsEnabled(): bool
    {
        return self::$checkNameConstraints;
    }

    /**
     * Makes validateSignature() accept certificates with this critical extension
     *
     * Use this for an extension that phpseclib doesn't process but that the application checks itself
     *
     * @param string $name an OID or the name of one, eg. id-ce-certificatePolicies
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
     * Returns the critical extensions of this certificate that validateSignature() rejects it for
     *
     * @return list<string> the names of the extensions, or their OIDs if they don't have names
     */
    public function getUnhandledCriticalExtensions(): array
    {
        $this->compile();
        if (!isset($this->constructed['tbsCertificate']['extensions'])) {
            return [];
        }
        return self::getUnhandledCriticalExtensionsHelper(
            $this->constructed['tbsCertificate']['extensions'],
            self::HANDLED_CRITICAL_EXTENSIONS,
            self::$handledCriticalExtensions
        );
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

    private static function loadString(string $cert, int $mode): Constructed
    {
        if ($mode !== ASN1::FORMAT_DER) {
            $newcert = ASN1::extractBER($cert);
            if ($mode === ASN1::FORMAT_PEM && $cert == $newcert) {
                throw new UnexpectedValueException('Unable to decode PEM');
            }
            $cert = $newcert;
        }

        $decoded = ASN1::decodeBER($cert);

        $rules = [];
        $rules['tbsCertificate']['extensions']['*'] = self::mapInExtensions(...);
        $rules['tbsCertificate']['subject']['rdnSequence']['*']['*'] = self::mapInDNs(...);
        $rules['tbsCertificate']['issuer']['rdnSequence']['*']['*'] = self::mapInDNs(...);
        $rules['tbsCertificate']['subjectPublicKeyInfo'] = static function (Constructed &$key): void {
            try {
                $key = PublicKeyLoader::load($key->getEncoded());
                if ($key instanceof RSA && $key->getLoadedFormat() === 'PKCS8') {
                    $key = $key->withPadding(RSA::SIGNATURE_PKCS1);
                }
            } catch (NoKeyLoadedException) {
            }
        };

        return ASN1::mapConstructed($decoded, Maps\Certificate::MAP, $rules);
    }

    /**
     * @return array<string, mixed>|'...'
     */
    public function currentlyDecoded(): array|string
    {
        return $this->constructed->currentlyDecoded();
    }

    private function mapOutDNs(string $path): void
    {
        $dns = &Arrays::subArray($this->constructed, $path);

        if (!$dns) {
            return;
        }

        self::mapOutDNsInner($dns);
    }

    private function mapOutExtensions(): void
    {
        $extensions = &Arrays::subArray($this->constructed, 'tbsCertificate/extensions');
        if (!$extensions || ($extensions instanceof Constructed && $extensions->hasEncoded())) {
            return;
        }

        self::mapOutExtensionsHelper($extensions);
    }

    public function setPadding(int $padding): void
    {
        $publicKey = &$this->constructed['tbsCertificate']['subjectPublicKeyInfo'];
        if (!$publicKey instanceof RSA) {
            throw new BadMethodCallException('Padding can only be set for RSA X509 certificates');
        }

        $publicKey = $publicKey->withPadding($padding);
    }

    public function setHash(string $hash): void
    {
        $publicKey = &$this->constructed['tbsCertificate']['subjectPublicKeyInfo'];
        if (!$publicKey instanceof RSA && !$publicKey instanceof EC) {
            throw new BadMethodCallException('Hash can only be set for RSA or EC X509 certificates');
        }

        $publicKey = $publicKey->withHash($hash);
    }

    public function setMGFHash(string $hash): void
    {
        $publicKey = &$this->constructed['tbsCertificate']['subjectPublicKeyInfo'];
        if (!$publicKey instanceof RSA) {
            throw new BadMethodCallException('MGF Hash can only be set for RSA X509 certificates');
        }

        $publicKey = $publicKey->withMGFHash($hash);
    }

    public function setLabel(string $label): void
    {
        $publicKey = &$this->constructed['tbsCertificate']['subjectPublicKeyInfo'];
        if (!$publicKey instanceof RSA) {
            throw new BadMethodCallException('MGF Hash can only be set for RSA X509 certificates');
        }

        $publicKey = $publicKey->withLabel($label);
    }

    public function getPublicKey(): AsymmetricKey&PublicKey
    {
        // X509::load() accepts arrays so PublicKeyLoader::load() can get here with an array that isn't a certificate
        if (!($this->constructed['tbsCertificate']['subjectPublicKeyInfo'] ?? null) instanceof PublicKey) {
            throw new UnexpectedValueException('Unable to decode subjectPublicKeyInfo');
        }

        /** @var AsymmetricKey&PublicKey $publicKey */
        $publicKey = $this->constructed['tbsCertificate']['subjectPublicKeyInfo'];
        return $publicKey;
    }

    /**
     * @param array<string, mixed>|string|Element $props
     */
    public function setSubjectDN(array|string|Element $props): void
    {
        self::setDNInternal($this->constructed['tbsCertificate']['subject'], $props);
    }

    /**
     * @param array<string, mixed>|string|Element $props
     */
    public function setIssuerDN(array|string|Element $props): void
    {
        self::setDNInternal($this->constructed['tbsCertificate']['issuer'], $props);
    }

    public function resetSubjectDN(): void
    {
        self::setDNInternal($this->constructed['tbsCertificate']['subject'], []);
    }

    public function resetIssuerDN(): void
    {
        self::setDNInternal($this->constructed['tbsCertificate']['issuer'], []);
    }

    /**
     * A DN that was set to an Element is decoded the way any other Element is: by encoding and reloading
     */
    private function decodeElementDN(string $which): void
    {
        if ($this->constructed['tbsCertificate'][$which] instanceof Element) {
            $this->compile();
        }
    }

    public function removeIssuerDNProps(string $propName): void
    {
        $this->decodeElementDN('issuer');
        self::removeDNPropsInternal($this->constructed['tbsCertificate']['issuer'], $propName);
    }

    public function removeSubjectDNProps(string $propName): void
    {
        $this->decodeElementDN('subject');
        self::removeDNPropsInternal($this->constructed['tbsCertificate']['subject'], $propName);
    }

    /**
     * @param string|BaseString|array<string|BaseType|Element|array<string, mixed>>|Element|Constructed $value
     */
    public function addIssuerDNProp(string $propName, string|BaseString|array|Element|Constructed $value): void
    {
        $this->decodeElementDN('issuer');
        self::addDNPropsInternal($this->constructed['tbsCertificate']['issuer'], $propName, $value);
    }

    /**
     * @param string|BaseString|array<string|BaseType|Element|array<string, mixed>>|Element|Constructed $value
     */
    public function addSubjectDNProp(string $propName, string|BaseString|array|Element|Constructed $value): void
    {
        $this->decodeElementDN('subject');
        self::addDNPropsInternal($this->constructed['tbsCertificate']['subject'], $propName, $value);
    }

    /**
     * @param array<string|BaseString|array<string|BaseType|Element|array<string, mixed>>|Element|Constructed> $values
     */
    public function addIssuerDNProps(string $propName, array $values): void
    {
        foreach ($values as $value) {
            $this->addIssuerDNProp($propName, $value);
        }
    }

    /**
     * @param array<string|BaseString|array<string|BaseType|Element|array<string, mixed>>|Element|Constructed> $values
     */
    public function addSubjectDNProps(string $propName, array $values): void
    {
        foreach ($values as $value) {
            $this->addSubjectDNProp($propName, $value);
        }
    }

    public function hasSubjectDNProp(string $propName): bool
    {
        $this->decodeElementDN('subject');
        return self::hasDNPropsInternal($this->constructed['tbsCertificate']['subject'], $propName);
    }

    public function hasIssuerDNProp(string $propName): bool
    {
        $this->decodeElementDN('issuer');
        return self::hasDNPropsInternal($this->constructed['tbsCertificate']['issuer'], $propName);
    }

    /**
     * @return list<BaseType|Element|array<mixed>>
     */
    public function getSubjectDNProps(string $propName): array
    {
        $this->decodeElementDN('subject');
        return self::retrieveDNProps($this->constructed['tbsCertificate']['subject'], $propName);
    }

    /**
     * @return list<BaseType|Element|array<mixed>>
     */
    public function getIssuerDNProps(string $propName): array
    {
        $this->decodeElementDN('issuer');
        return self::retrieveDNProps($this->constructed['tbsCertificate']['issuer'], $propName);
    }

    /**
     * @return ($format is self::DN_ARRAY ? array{rdnSequence: array<int, mixed>} : (
     *     $format is self::DN_OPENSSL ? array<string, string|BaseType|list<string|BaseType>> : string
     * ))
     */
    public function getSubjectDN(int $format = self::DN_STRING): array|string
    {
        $this->decodeElementDN('subject');
        return self::formatDN($this->constructed['tbsCertificate']['subject'], $format);
    }

    /**
     * @return ($format is self::DN_ARRAY ? array{rdnSequence: array<int, mixed>} : (
     *     $format is self::DN_OPENSSL ? array<string, string|BaseType|list<string|BaseType>> : string
     * ))
     */
    public function getIssuerDN(int $format = self::DN_STRING): array|string
    {
        $this->decodeElementDN('issuer');
        return self::formatDN($this->constructed['tbsCertificate']['issuer'], $format);
    }

    public function setPublicKey(PublicKey $publicKey): void
    {
        $this->constructed['tbsCertificate']['subjectPublicKeyInfo'] = $publicKey;
    }

    public function hasPublicKey(): bool
    {
        return $this->constructed['tbsCertificate']['subjectPublicKeyInfo'] instanceof PublicKey;
    }

    public function removePublicKey(): void
    {
        $this->constructed['tbsCertificate']['subjectPublicKeyInfo'] = [
            'algorithm' => ['algorithm' => '0.0'],
            'subjectPublicKey' => "\0",
        ];
    }

    /**
     * Set certificate start date
     */
    public function setStartDate(\DateTimeInterface|string $date): void
    {
        $this->constructed['tbsCertificate']['validity']['notBefore'] = ASN1::formatTime($date);
    }

    /**
     * Set certificate end date
     *
     * The CA/Browser Forum recommends that the end date not be more than 25 years out for a CA:
     * https://cabforum.org/working-groups/server/baseline-requirements/requirements/#71211-root-ca-validity
     */
    public function setEndDate(\DateTimeInterface|string $date): void
    {
        /*
          To indicate that a certificate has no well-defined expiration date,
          the notAfter SHOULD be assigned the GeneralizedTime value of
          99991231235959Z.

          -- http://tools.ietf.org/html/rfc5280#section-4.1.2.5
        */
        if (is_string($date) && strtolower($date) === 'lifetime') {
            $date = new GeneralizedTime('9999-12-31 23:59:59', new \DateTimeZone('UTC'));
        }

        $this->constructed['tbsCertificate']['validity']['notAfter'] = ASN1::formatTime($date);
    }

    public function setSerialNumber(string|BigInteger $serial, int $base = 256): void
    {
        if (is_string($serial)) {
            $serial = new BigInteger($serial, $base);
        }
        if ($serial->isNegative()) {
            $serial = new BigInteger($serial->toBytes(true), 256);
        }
        $this->constructed['tbsCertificate']['serialNumber'] = $serial;
    }

    /**
     * @param array{binary?: bool, ...} $options
     */
    public function toString(array $options = []): string
    {
        $publicKey = $this->constructed['tbsCertificate']['subjectPublicKeyInfo'];
        if ($publicKey instanceof PublicKey) {
            $origKey = $publicKey;
            $format = $publicKey instanceof RSA && ($publicKey->getPadding() & RSA::SIGNATURE_PSS) ? 'PSS' : 'PKCS8';
            $this->constructed['tbsCertificate']['subjectPublicKeyInfo'] = new Element($publicKey->toString($format, ['binary' => true]));
        }

        $this->mapOutDNs('tbsCertificate/issuer/rdnSequence');
        $this->mapOutDNs('tbsCertificate/subject/rdnSequence');
        $this->mapOutExtensions();

        $cert = ASN1::encodeDER($this->constructed, Maps\Certificate::MAP);

        if (isset($origKey)) {
            $this->constructed['tbsCertificate']['subjectPublicKeyInfo'] = $origKey;
        }

        if ($options['binary'] ?? self::$binary) {
            return $cert;
        }

        return "-----BEGIN CERTIFICATE-----\r\n" . chunk_split(Strings::base64_encode($cert), 64) . '-----END CERTIFICATE-----';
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

    public function setSubjectKeyIdentifier(string|OctetString $value): void
    {
        if (is_string($value)) {
            $value = new OctetString($value);
        }
        $this->setExtension('id-ce-subjectKeyIdentifier', $value);
    }

    /**
     * Compute a public key identifier.
     *
     * Although key identifiers may be set to any unique value, this function
     * computes key identifiers from public key according to the two
     * recommended methods (4.2.1.2 RFC 5280).
     *
     * @link https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.2
    */
    public function createSubjectKeyIdentifier(int $method = 1): string
    {
        if ($method !== 1 && $method !== 2) {
            throw new InvalidArgumentException('method must be either 1 or 2');
        }

        if (!$this->constructed['tbsCertificate']['subjectPublicKeyInfo'] instanceof PublicKey) {
            throw new UnexpectedValueException('createSubjectKeyIdentifier only works if the public key is actually recognized by phpseclib as a public key');
        }

        $key = $this->constructed['tbsCertificate']['subjectPublicKeyInfo']->toString('PKCS8', ['binary' => true]);
        $hash = new Hash('sha1');
        $hash = $hash->hash($key);

        if ($method === 2) {
            $hash = substr($hash, -8);
            $hash[0] = chr((ord($hash[0]) & 0x0F) | 0x40);
        }
        $this->setExtension('id-ce-subjectKeyIdentifier', $hash);

        return $hash;
    }

    /**
     * @return list<string>
     */
    public function listExtensions(): array
    {
        if (!isset($this->constructed['tbsCertificate']['extensions'])) {
            return [];
        }
        $exts = [];
        foreach ($this->constructed['tbsCertificate']['extensions'] as $ext) {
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
        if (!isset($this->constructed['tbsCertificate']['extensions'])) {
            return null;
        }
        foreach ($this->constructed['tbsCertificate']['extensions'] as $ext) {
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

    public function hasExtension(string $name): bool
    {
        if (!isset($this->constructed['tbsCertificate']['extensions'])) {
            return false;
        }
        foreach ($this->constructed['tbsCertificate']['extensions'] as $ext) {
            if (!$ext['extnId'] instanceof OID) {
                $ext['extnId'] = new OID($ext['extnId']);
            }
            if (self::extensionMatch($name, $ext['extnId'])) {
                return true;
            }
        }
        return false;
    }

    /**
     * The value of an extension as it is now: an array if it was set with setExtension() or an object if it was loaded
     *
     * getExtension() calls compile(), which encodes and reloads the whole certificate after any change, so methods
     * that read an extension only to change it, and may be called repeatedly, use this instead. An Element is only
     * decoded by compile(), though
     *
     * @return array<int|string, mixed>|string|BaseType|Element|null
     */
    private function getExtensionValueToUpdate(string $name): array|string|BaseType|Element|null
    {
        if (!isset($this->constructed['tbsCertificate']['extensions'])) {
            return null;
        }
        foreach ($this->constructed['tbsCertificate']['extensions'] as $ext) {
            if (self::extensionMatch($name, $ext['extnId'])) {
                return $ext['extnValue'] instanceof Element ? $this->getExtension($name)['extnValue'] : $ext['extnValue'];
            }
        }
        return null;
    }

    // $value could be Element|BaseType|BigInteger|string|array|int|float|bool|null
    // and by array that means any of the non-array types in any combination. eg.
    // [Constructed, int] would be sufficient as would [array, BaseType]
    public function setExtension(string $name, mixed $value, ?bool $critical = null): void
    {
        $origCritical = $critical;
        $critical ??= self::getExtensionCriticalValue($name);
        if (isset($this->constructed['tbsCertificate']['extensions'])) {
            foreach ($this->constructed['tbsCertificate']['extensions'] as $i => $ext) {
                $ext = &$this->constructed['tbsCertificate']['extensions'][$i];
                if (self::extensionMatch($name, $ext['extnId'])) {
                    $ext['extnValue'] = $value;
                    if (isset($origCritical)) {
                        $ext['critical'] = $origCritical;
                    }
                    return;
                }
                unset($ext);
            }
        } else {
            $this->constructed['tbsCertificate']['extensions'] = [];
        }

        $this->constructed['tbsCertificate']['extensions'][] = [
            'extnId' => $name,
            'critical' => $critical,
            'extnValue' => $value,
        ];
    }

    // remove all instances of a particular extension
    public function removeExtension(string $name): void
    {
        if (!isset($this->constructed['tbsCertificate']['extensions'])) {
            return;
        }
        foreach ($this->constructed['tbsCertificate']['extensions'] as $i => $ext) {
            if (self::extensionMatch($name, $ext['extnId'])) {
                unset($this->constructed['tbsCertificate']['extensions'][$i]);
            }
        }
    }

    private function testForSelfSigned(): void
    {
        $oldKeyUsage = self::$checkKeyUsage;
        $oldBasicConstraints = self::$checkBasicConstraints;
        self::$checkKeyUsage = false;
        self::$checkBasicConstraints = false;
        // isIssuerOf() can throw, eg. on a malformed authority key identifier, and the checks mustn't stay off if it
        // does
        try {
            $selfSigned = $this->isIssuerOf($this);
        } finally {
            self::$checkBasicConstraints = $oldBasicConstraints;
            self::$checkKeyUsage = $oldKeyUsage;
        }
        if (!$selfSigned) {
            throw new BadMethodCallException('This method is only available for self signed certificates');
        }
    }

    private function isSelfSigned(): bool
    {
        try {
            $this->testForSelfSigned();
            return true;
        } catch (BadMethodCallException) {
            return false;
        }
    }

    /**
     * @param array<string, mixed>|string|Element $props
     */
    public function setDN(array|string|Element $props): void
    {
        $this->testForSelfSigned();

        $this->setSubjectDN($props);
        $this->setIssuerDN($props);
    }

    public function resetDN(): void
    {
        $this->resetSubjectDN();
        $this->resetIssuerDN();
    }

    public function removeDNProps(string $propName): void
    {
        $this->testForSelfSigned();

        $this->removeIssuerDNProps($propName);
        $this->removeSubjectDNProps($propName);
    }

    /**
     * @param string|BaseString|array<string|BaseType|Element|array<string, mixed>>|Element|Constructed $value
     */
    public function addDNProp(string $propName, string|BaseString|array|Element|Constructed $value): void
    {
        $this->testForSelfSigned();

        $this->addSubjectDNProp($propName, $value);
        $this->addIssuerDNProp($propName, $value);
    }

    /**
     * @param array<string|BaseString|array<string|BaseType|Element|array<string, mixed>>|Element|Constructed> $values
     */
    public function addDNProps(string $propName, array $values): void
    {
        $this->testForSelfSigned();

        $this->addSubjectDNProps($propName, $values);
        $this->addIssuerDNProps($propName, $values);
    }

    /**
     * @return list<BaseType|Element|array<mixed>>
     */
    public function getDNProps(string $propName): array
    {
        $this->testForSelfSigned();

        return $this->getSubjectDNProps($propName);
    }

    public function hasDNProp(string $propName): bool
    {
        $this->testForSelfSigned();

        return $this->hasSubjectDNProp($propName);
    }

    /**
     * @return ($format is self::DN_ARRAY ? array{rdnSequence: array<int, mixed>} : (
     *     $format is self::DN_OPENSSL ? array<string, string|BaseType|list<string|BaseType>> : string
     * ))
     */
    public function getDN(int $format = self::DN_STRING): array|string
    {
        $this->testForSelfSigned();

        return $this->getSubjectDN($format);
    }

    public function setKeyIdentifier(string|OctetString $value): void
    {
        $this->testForSelfSigned();

        $this->setAuthorityKeyIdentifier($value);
        $this->setSubjectKeyIdentifier($value);
    }

    public function createKeyIdentifier(int $method = 1): void
    {
        $this->testForSelfSigned();

        $this->setAuthorityKeyIdentifier($this->createSubjectKeyIdentifier($method));
    }

    /**
     * Set the domain name's which the cert is to be valid for
     *
     * These days browsers usually ignore the CN DN attribute, relying exclusively on the
     * subjectAltName extension, however, some tools still look at it
     */
    public function addDomains(string ...$domains): void
    {
        if (!$this->hasSubjectDNProp('id-at-commonName')) {
            $this->addSubjectDNProp('id-at-commonName', $domains[0]);
        }
        $ext = $this->getExtensionValueToUpdate('id-ce-subjectAltName') ?? [];
        foreach ($domains as $domain) {
            $ext[] = ['dNSName' => $domain];
        }
        // "If subject naming information is present only in the subjectAltName extension
        //  (e.g., a key bound only to an email address or URI), then the subject
        //  name MUST be an empty sequence and the subjectAltName extension MUST
        //  be critical."
        // -- https://www.rfc-editor.org/rfc/rfc5280#page-24
        //
        // that said, in practice, it seems like browsers do *not* support certs with
        // empty DNs, regardless of whether or not the subjectAltName extension is marked
        // as critical
        $this->setExtension('id-ce-subjectAltName', $ext, false);
    }

    /**
     * Set the IP Addresses's which the cert is to be valid for
     */
    public function addIPAddresses(string ...$ipAddresses): void
    {
        $ext = $this->getExtensionValueToUpdate('id-ce-subjectAltName') ?? [];
        foreach ($ipAddresses as $ipAddress) {
            $ext[] = ['iPAddress' => $ipAddress];
        }
        $this->setExtension('id-ce-subjectAltName', $ext, false);
    }

    /**
     * Adds an image to the subjectLogo of the logotype extension
     *
     * If $uris is null the image is embedded in the certificate as a data: URL - SVG images
     * are gzip compressed first, as RFC 9399 requires. $hashes should include the hash that
     * the certificate is going to be signed with: "CAs MUST use the one-way hash function
     * that is associated with the certificate signature to compute one hash value"
     *
     * @param string|array<string>|null $uris
     * @param string|array<string> $hashes
     * @link https://www.rfc-editor.org/rfc/rfc9399#section-4.1
     */
    public function addSubjectLogo(string $mediaType, string $data, string|array|null $uris = null, string|array $hashes = 'sha256'): void
    {
        $this->addLogo('subjectLogo', $mediaType, $data, $uris, $hashes);
    }

    /**
     * Adds an image to the issuerLogo of the logotype extension
     *
     * Works the same way as addSubjectLogo()
     *
     * @param string|array<string>|null $uris
     * @param string|array<string> $hashes
     * @link https://www.rfc-editor.org/rfc/rfc9399#section-4.1
     */
    public function addIssuerLogo(string $mediaType, string $data, string|array|null $uris = null, string|array $hashes = 'sha256'): void
    {
        $this->addLogo('issuerLogo', $mediaType, $data, $uris, $hashes);
    }

    /**
     * @param string|array<string>|null $uris
     * @param string|array<string> $hashes
     */
    private function addLogo(string $type, string $mediaType, string $data, string|array|null $uris, string|array $hashes): void
    {
        $isSVG = self::isSVG($mediaType);
        // the hash is calculated over the uncompressed SVG
        if ($isSVG && str_starts_with($data, "\x1f\x8b")) {
            $data = Strings::decompress($data, self::MAX_LOGO_SIZE);
            if ($data === null) {
                throw new InvalidArgumentException('Unable to decompress gzip compressed SVG');
            }
        }
        // "The XML structure in the SVG file MUST use linefeed (0x0A) as the end-of-line
        //  (EOL) character when calculating a hash over the SVG image."
        // -- https://www.rfc-editor.org/rfc/rfc9399#section-5
        if ($isSVG) {
            $data = str_replace(["\r\n", "\r"], "\n", $data);
        }

        $logotypeHash = [];
        foreach ((array) $hashes as $hash) {
            $hash = strtolower($hash);
            $algorithm = match ($hash) {
                'md2', 'md5' => $hash,
                'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512/224', 'sha512/256' => "id-$hash",
                'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512' => 'id-' . str_replace('-', '/', $hash),
                default => throw new UnsupportedAlgorithmException("$hash is not a supported algorithm: try md2, md5, sha1, sha224, sha256, sha384, sha512, sha512/224, sha512/256, sha3-224, sha3-256, sha3-384 or sha3-512 instead")
            };
            $logotypeHash[] = [
                'hashAlg' => ['algorithm' => $algorithm],
                'hashValue' => (new Hash($hash))->hash($data),
            ];
        }

        if (!isset($uris)) {
            // "When an SVG image is embedded in the certificate extension using the "data" URL
            //  scheme, the SVG image data MUST be provided in GZIP-compressed form"
            // -- https://www.rfc-editor.org/rfc/rfc9399#section-5
            if ($isSVG && !function_exists('gzencode')) {
                throw new BadConfigurationException('gzencode() is not available');
            }
            $uris = "data:$mediaType;base64," . base64_encode($isSVG ? gzencode($data, 9) : $data);
        }

        $ext = $this->hasExtension('id-pe-logotype') ? $this->getExtension('id-pe-logotype')['extnValue'] : [];
        if (isset($ext[$type]) && !isset($ext[$type]['direct'])) {
            throw new InvalidStateException("$type uses indirect addressing so no image can be added to it");
        }
        $ext[$type]['direct']['image'][] = [
            'imageDetails' => [
                'mediaType' => $mediaType,
                'logotypeHash' => $logotypeHash,
                'logotypeURI' => (array) $uris,
            ],
        ];
        $this->setExtension('id-pe-logotype', $ext);
    }

    /**
     * Returns the images in the subjectLogo of the logotype extension
     *
     * Each image is returned as an array with mediaType, uris, hashes and data keys. hashes
     * maps hash names to raw hash values. data is the image itself if it's embedded as a
     * data: URL (gzip compressed SVGs are decompressed) and null otherwise.
     *
     * An empty array is returned if there is no subjectLogo or if it uses indirect addressing.
     * Audio, image info, community logos and other logos can be accessed via getExtension().
     *
     * @return list<array{
     *     mediaType: string,
     *     uris: list<string>,
     *     hashes: array<string, string>,
     *     data: ?string,
     * }>
     * @link https://www.rfc-editor.org/rfc/rfc9399#section-4.1
     */
    public function getSubjectLogos(): array
    {
        return $this->getLogos('subjectLogo');
    }

    /**
     * Returns the images in the issuerLogo of the logotype extension
     *
     * Works the same way as getSubjectLogos()
     *
     * @return list<array{
     *     mediaType: string,
     *     uris: list<string>,
     *     hashes: array<string, string>,
     *     data: ?string,
     * }>
     * @link https://www.rfc-editor.org/rfc/rfc9399#section-4.1
     */
    public function getIssuerLogos(): array
    {
        return $this->getLogos('issuerLogo');
    }

    /**
     * @return list<array{
     *     mediaType: string,
     *     uris: list<string>,
     *     hashes: array<string, string>,
     *     data: ?string,
     * }>
     */
    private function getLogos(string $type): array
    {
        $ext = $this->hasExtension('id-pe-logotype') ? $this->getExtension('id-pe-logotype')['extnValue'] : [];
        if (!isset($ext[$type]['direct']['image'])) {
            return [];
        }

        $logos = [];
        foreach ($ext[$type]['direct']['image'] as $image) {
            $details = $image['imageDetails'];
            // only the values that are returned are converted to strings - converting the
            // whole extension with toArray(true) would also decode everything else in it
            $hashes = [];
            foreach ($details['logotypeHash'] as $hash) {
                $hashes[preg_replace('#^id-#', '', (string) $hash['hashAlg']['algorithm'])] = (string) $hash['hashValue'];
            }
            $uris = [];
            foreach ($details['logotypeURI'] as $uri) {
                $uris[] = (string) $uri;
            }
            $data = null;
            foreach ($uris as $uri) {
                $data = self::decodeDataURL($uri);
                if (isset($data)) {
                    break;
                }
            }
            $logos[] = [
                'mediaType' => (string) $details['mediaType'],
                'uris' => $uris,
                'hashes' => $hashes,
                'data' => $data,
            ];
        }
        return $logos;
    }

    private static function isSVG(string $mediaType): bool
    {
        return str_starts_with(strtolower($mediaType), 'image/svg+xml');
    }

    /**
     * Decodes a data: URL per RFC 2397, decompressing it if it's gzip compressed
     *
     * Returns null if $uri isn't a data: URL
     *
     * @link https://www.rfc-editor.org/rfc/rfc2397
     */
    private static function decodeDataURL(string $uri): ?string
    {
        if (!preg_match('#^data:([^,]*),(.*)$#is', $uri, $matches)) {
            return null;
        }
        $data = str_ends_with(strtolower($matches[1]), ';base64') ?
            base64_decode($matches[2]) :
            rawurldecode($matches[2]);
        if (str_starts_with($data, "\x1f\x8b")) {
            $decompressed = Strings::decompress($data, self::MAX_LOGO_SIZE);
            if ($decompressed !== null) {
                $data = $decompressed;
            }
        }
        return $data;
    }

    /**
     * Turns the certificate into a certificate authority
     */
    public function makeCA(): void
    {
        $keyUsage = $this->getExtensionValueToUpdate('id-ce-keyUsage') ?? [];
        if ($keyUsage instanceof BitString) {
            $keyUsage = $keyUsage->mappedValue;
        }
        $this->setExtension(
            'id-ce-keyUsage',
            array_values(array_unique(array_merge($keyUsage, ['cRLSign', 'keyCertSign', 'digitalSignature'])))
        );
        $basicConstraints = $this->getExtensionValueToUpdate('id-ce-basicConstraints') ?? [];
        if ($basicConstraints instanceof Constructed) {
            $basicConstraints = $basicConstraints->toArray();
        }
        // "Conforming CAs MUST include this extension in all CA certificates
        //  that contain public keys used to validate digital signatures on
        //  certificates and MUST mark the extension as critical in such
        //  certificates.  This extension MAY appear as a critical or non-
        //  critical extension in CA certificates that contain public keys used
        //  exclusively for purposes other than validating digital signatures on
        //  certificates.  Such CA certificates include ones that contain public
        //  keys used exclusively for validating digital signatures on CRLs and
        //  ones that contain key management public keys used with certificate
        //  enrollment protocols.  This extension MAY appear as a critical or
        //  non-critical extension in end entity certificates."
        // -- https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.9
        $this->setExtension(
            'id-ce-basicConstraints',
            array_merge($basicConstraints, ['cA' => true]),
            true
        );

        if (!$this->hasExtension('id-ce-subjectKeyIdentifier')) {
            $this->createSubjectKeyIdentifier();
        }
        if (!$this->hasExtension('id-ce-authorityKeyIdentifier')) {
            $keyIdentifier = $this->getExtensionValueToUpdate('id-ce-subjectKeyIdentifier');
            $this->setAuthorityKeyIdentifier($keyIdentifier instanceof OctetString ? $keyIdentifier->value : $keyIdentifier);
        }
    }

    /**
     * Register the mapping for a custom/unsupported extension.
     *
     * @param array{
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
     * } $mapping
     */
    public static function registerExtension(string $id, array $mapping): void
    {
        if (is_array(self::getMapping($id))) {
            throw new InvalidStateException(
                "Extension $id has already been defined with a different mapping."
            );
        }

        self::$extensions[$id] = $mapping;
    }

    /**
     * Returns the mapping for a registered extension or null if $id isn't registered
     *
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
    public static function getRegisteredExtension(string $id): ?array
    {
        return self::$extensions[$id] ?? null;
    }

    /**
     * Setting $date to null for this function will mean that no date validation takes place.
     * This is in contrast to what null means in the getValidityPeriodError() function
     */
    public static function setTargetValidationDate(\DateTimeInterface|string|null $date = null): void
    {
        self::$targetValidationDate = $date;
    }

    public static function getTargetValidationDate(): \DateTimeInterface|string|null
    {
        return self::$targetValidationDate;
    }

    public function getSignableSection(): string
    {
        $this->compile();
        return $this->constructed['tbsCertificate']->getEncoded();
    }

    public function setSignature(string $signature): void
    {
        $this->constructed['signature'] = new BitString("\0$signature");
    }

    /**
     * Identify signature algorithm from private key
     */
    public function identifySignatureAlgorithm(#[\SensitiveParameter] PrivateKey $key): void
    {
        $algorithm = self::identifySignatureAlgorithmHelper($key);
        $this->constructed['tbsCertificate']['signature'] = $algorithm;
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

    /**
     * Validate an X.509 certificate against a URL
     *
     * The URL's host is checked against the certificate's dNSName and
     * iPAddress subjectAltNames, a match with any one of them being enough. If
     * there's no subjectAltName extension the subject's common name is used
     * instead.
     *
     * Per RFC 9525, a wildcard is only honored as the entire left-most label
     * of a name, where it matches exactly one label. E.g., *.a.com matches
     * foo.a.com but not bar.foo.a.com or a.com. Names with wildcards anywhere
     * else (e.g., f*.com) don't match anything.
     */
    public function validateURL(string $url): bool
    {
        $components = parse_url($url);
        if (!isset($components['host'])) {
            throw new UnexpectedValueException('Unable to parse URL');
        }

        // IPv6 addresses in URLs are enclosed in square brackets
        $host = $components['host'];
        if (strlen($host) > 2 && $host[0] === '[' && $host[strlen($host) - 1] === ']') {
            $host = substr($host, 1, -1);
        }
        $ip = inet_pton($host);

        if ($names = $this->getExtension('id-ce-subjectAltName')) {
            if (!$names['extnValue'] instanceof Constructed) {
                return false;
            }
            foreach ($names['extnValue'] as $name) {
                $key = $name->index;
                $value = (string) $name->value;
                switch ($key) {
                    case 'dNSName':
                        /* From RFC2818 "HTTP over TLS":

                           If a subjectAltName extension of type dNSName is present, that MUST
                           be used as the identity. Otherwise, the (most specific) Common Name
                           field in the Subject field of the certificate MUST be used. Although
                           the use of the Common Name is existing practice, it is deprecated and
                           Certification Authorities are encouraged to use the dNSName instead. */
                        // RFC 9525 section 6.2: IP addresses are only ever compared with iPAddress entries
                        if ($ip === false && $this->matchesWildcard($value, $components['host'])) {
                            return true;
                        }
                        break;
                    case 'iPAddress':
                        /* From RFC2818 "HTTP over TLS":

                           In some cases, the URI is specified as an IP address rather than a
                           hostname. In this case, the iPAddress subjectAltName must be present
                           in the certificate and must exactly match the IP in the URI. */
                        if ($ip !== false && inet_pton($value) === $ip) {
                            return true;
                        }
                }
            }
            return false;
        }

        // per the RFC2818 quote above, IP addresses have to be in the subjectAltName
        if ($ip !== false) {
            return false;
        }

        // RFC2818 says to use the most specific CN. when there's more than one that's the last one
        if ($value = $this->getSubjectDNProps('id-at-commonName')) {
            return $this->matchesWildcard((string) end($value), $components['host']);
        }

        return false;
    }

    /**
     * Check a host against a name from a certificate
     *
     * Names are compared case-insensitively. Per RFC 9525 section 6.3, a wildcard is only honored when it's
     * the only one in the name and it's the entire left-most label (eg. *.example.com). It then matches
     * exactly one label, which can't be empty. Names with wildcards anywhere else (eg. f*.example.com,
     * www.*.example.com or *.*.example.com) are invalid and match nothing.
     *
     * This used to be done by turning the name into a regex, with each * becoming [^.]*. That allowed
     * wildcards anywhere and names with lots of them (eg. *a*a*a*a*a.example.com) made for regexes that
     * backtracked so much that PCRE gave up.
     */
    private function matchesWildcard(string $name, string $host): bool
    {
        // example.com. and example.com are the same host. without this the trailing dot in *.com. would get it past
        // the check for wildcards for whole top-level domains
        $name = rtrim($name, '.');
        $host = rtrim($host, '.');

        if (!str_contains($name, '*')) {
            return strcasecmp($name, $host) === 0;
        }

        if (substr_count($name, '*') > 1 || strlen($name) < 3 || !str_starts_with($name, '*.')) {
            return false;
        }

        // a wildcard can't cover a whole top-level domain (eg. *.com). that's not a full public suffix check
        // (*.co.uk would still be accepted) but CAs aren't supposed to issue certs like that anyway
        if (!str_contains(substr($name, 2), '.')) {
            return false;
        }

        // the left-most label of the host is what the wildcard matches. strpos() returning 0 means it's empty
        $pos = strpos($host, '.');
        if (!$pos) {
            return false;
        }

        return strcasecmp(substr($name, 1), substr($host, $pos)) === 0;
    }

    /**
     * Returns why the certificate isn't valid on a date, or null if it is
     *
     * If $date isn't defined it is assumed to be the current date.
     */
    private function getValidityPeriodError(\DateTimeInterface|string|null $date = null): ?ValidationErrorReason
    {
        if (!$date instanceof \DateTimeInterface) {
            $date = new \DateTimeImmutable($date ?? 'now', new \DateTimeZone(@date_default_timezone_get()));
        }

        $notBefore = $this->constructed['tbsCertificate']['validity']['notBefore'];
        $notBefore = $notBefore['generalTime'] ?? $notBefore['utcTime'];

        $notAfter = $this->constructed['tbsCertificate']['validity']['notAfter'];
        $notAfter = $notAfter['generalTime'] ?? $notAfter['utcTime'];

        $notBefore = new \DateTimeImmutable("$notBefore", new \DateTimeZone(@date_default_timezone_get()));
        $notAfter = new \DateTimeImmutable("$notAfter", new \DateTimeZone(@date_default_timezone_get()));

        return match (true) {
            $date < $notBefore => ValidationErrorReason::NotYetValid,
            $date > $notAfter => ValidationErrorReason::Expired,
            default => null,
        };
    }

    /**
     * Sets the recursion limit
     *
     * When validating a signature it may be necessary to download intermediate certs from URI's.
     * An intermediate cert that linked to itself would result in an infinite loop so to prevent
     * that we set a recursion limit. A negative number means that there is no recursion limit.
     */
    public static function setRecurLimit(int $count): void
    {
        self::$recur_limit = $count;
    }

    /**
     * Returns true if the signature is verified, false if it is not correct or on error
     *
     * By default returns false for self-signed certs. Call validateSignature(false) to make this support
     * self-signed.
     *
     * The behavior of this function is inspired by {@link http://php.net/openssl-verify openssl_verify}.
     */
    public function validateSignature(bool $caonly = true): bool
    {
        return $this->validateSignatureCountable($caonly, 0) && $this->testPathLen() && $this->testNameConstraints();
    }

    /**
     * Returns why the last validateSignature() call returned false
     *
     * Returns null if it returned true, if it threw an exception (eg. because of an unsupported signature
     * algorithm) or if it hasn't been called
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
    private function fail(ValidationErrorReason $reason, int $depth, ?string $detail = null): bool
    {
        $this->validationError = new ValidationError($reason, $depth, $detail);
        return false;
    }

    /**
     * Tests whether or not the X509 cert issued the $subject
     *
     * If $subject is an array or an instance of Choice it should have _either_:
     *
     *  - issuerAndSerialNumber
     *  - subjectKeyIdentifier
     *
     * @param self|CRL|Choice|array{
     *     issuerAndSerialNumber: array{issuer: Choice|array{rdnSequence: array<int, mixed>}, serialNumber: BigInteger},
     * }|array{
     *     subjectKeyIdentifier: BaseType|Element,
     * } $subject
     * @param list<string> $expectedKeyUsage
     */
    public function isIssuerOf(self|CRL|Choice|array $subject, array $expectedKeyUsage = []): bool
    {
        if (self::$checkKeyUsage && !$this->isCA) {
            if (!$this->hasExtension('id-ce-keyUsage')) {
                return false;
            }
            $expected = match (true) {
                is_array($subject) || $subject instanceof Choice => $expectedKeyUsage,
                $subject instanceof self => ['keyCertSign'],
                // $subject instanceof CRL
                default => ['cRLSign'],
            };
            $ext = $this->getExtension('id-ce-keyUsage')['extnValue'];
            $found = false;
            foreach ($expected as $search) {
                if ($ext instanceof BitString && $ext->contains($search)) {
                    $found = true;
                }
            }
            if (!$found) {
                return false;
            }

            if (self::$checkBasicConstraints && in_array('keyCertSign', $expected)) {
                if (!$this->hasExtension('id-ce-basicConstraints')) {
                    return false;
                }
                $ext = $this->getExtension('id-ce-basicConstraints')['extnValue'];
                if (!$ext instanceof Constructed) {
                    return false;
                }
                switch (true) {
                    case $ext['cA'] instanceof Boolean && !$ext['cA']->value:
                    case is_bool($ext['cA']) && !$ext['cA']:
                        return false;
                }
            }
        }

        if (is_array($subject) || $subject instanceof Choice) {
            if (isset($subject['issuerAndSerialNumber'])) {
                $format = self::$strictDNComparison ? self::DN_ASN1 : self::DN_CANON;
                if (self::formatDN($subject['issuerAndSerialNumber']['issuer'], $format) === $this->getIssuerDN($format)) {
                    return $subject['issuerAndSerialNumber']['serialNumber']->equals($this->constructed['tbsCertificate']['serialNumber']);
                }
                return false;
            }
            if (isset($subject['subjectKeyIdentifier'])) {
                $subjectKeyID = $this->getExtension('id-ce-subjectKeyIdentifier');
                return isset($subjectKeyID) && $subject['subjectKeyIdentifier']->value === $subjectKeyID['extnValue']->value;
            }
            // it shouldn't be possible to get to this point
            return false;
        }

        $format = self::$strictDNComparison ? self::DN_ASN1 : self::DN_CANON;
        if ($subject->getIssuerDN($format) === $this->getSubjectDN($format)) {
            $authorityKey = $subject->getExtension('id-ce-authorityKeyIdentifier');
            if (isset($authorityKey) && !$authorityKey['extnValue'] instanceof Constructed) {
                return false;
            }
            $subjectKeyID = $this->getExtension('id-ce-subjectKeyIdentifier');
            switch (true) {
                case !isset($authorityKey) || !isset($subjectKeyID):
                case isset($authorityKey['extnValue']['keyIdentifier']) && $authorityKey['extnValue']['keyIdentifier']->value === $subjectKeyID['extnValue']->value:
                    if (isset($authorityKey) && isset($authorityKey['extnValue']['authorityCertSerialNumber']) && !$authorityKey['extnValue']['authorityCertSerialNumber']->equals($this['tbsCertificate']['serialNumber'])) {
                        return false;
                    }
                    return true;
            }
        }
        return false;
    }

    // returns true if the X509 is NOT revoked and false if it is
    private function validateNonRevokedStatus(int $depth = 0): bool
    {
        $crl = $this->getExtension('id-ce-cRLDistributionPoints');
        if ($crl) {
            // the CRL can't be checked if the extension that says where it is can't be decoded
            if (!$crl['extnValue'] instanceof Constructed) {
                return $this->fail(ValidationErrorReason::RevocationStatusUnknown, $depth, "id-ce-cRLDistributionPoints couldn't be decoded");
            }
            $key = '*/distributionPoint/fullName/*/uniformResourceIdentifier';
            try {
                $url = (string) Arrays::subArrayWithWildcards($crl['extnValue'], $key);
                // self::$inCRLFunction should return true if the serial number IS in the CRL. the certificate is passed
                // too, eg. for CRL::covers()
                if ((self::$inCRLFunction)($url, $this->constructed['tbsCertificate']['serialNumber'], $this)) {
                    return $this->fail(ValidationErrorReason::Revoked, $depth, $url);
                }
            } catch (UnexpectedValueException) {
                // there's not a URI for us to get the CRL from so we just won't check it
            }
        }
        return true;
    }

    /**
     * Validate a signature
     *
     * Performs said validation whilst keeping track of how many times validation method is called
     */
    private function validateSignatureCountable(bool $caonly, int $count): bool
    {
        $this->validationError = null;

        if ($count === self::$recur_limit) {
            return $this->fail(ValidationErrorReason::RecursionLimitReached, $count);
        }

        $unhandled = $this->getUnhandledCriticalExtensions();
        if (count($unhandled)) {
            return $this->fail(ValidationErrorReason::UnhandledCriticalExtension, $count, implode(', ', $unhandled));
        }
        if (isset($this->constructed['tbsCertificate']['extensions'])) {
            $duplicate = self::getDuplicateExtension($this->constructed['tbsCertificate']['extensions']);
            if (isset($duplicate)) {
                return $this->fail(ValidationErrorReason::DuplicateExtension, $count, $duplicate);
            }
        }

        foreach (self::$CAs as $ca) {
            // even if the cert is a self-signed one we still want to see if it's a CA;
            // if not, we'll conditionally return an error
            if ($ca->isIssuerOf($this)) {
                $signingCert = $ca;
                break;
            }
        }

        if (!isset($signingCert) && !$caonly && $this->isSelfSigned()) {
            $signingCert = $this;
        }

        if (!isset($signingCert)) {
            $signingCert = $this->testForIntermediate($count);
            if (!isset($signingCert)) {
                // testForIntermediate() leaves a more specific error behind when it can
                if (!isset($this->validationError)) {
                    $this->fail($this->isSelfSigned() ? ValidationErrorReason::SelfSigned : ValidationErrorReason::IssuerNotFound, $count);
                }
                return false;
            }
        }

        if (!$this->validateNonRevokedStatus($count)) {
            return false;
        }

        $signatureResult = self::validateSignatureHelper(
            $signingCert->getPublicKey(),
            $this->constructed['signatureAlgorithm']['algorithm'],
            $this->constructed['signature'],
            $this->constructed['tbsCertificate']->getEncoded()
        );
        if (!$signatureResult) {
            return $this->fail(ValidationErrorReason::InvalidSignature, $count);
        }
        if (isset(self::$targetValidationDate)) {
            $dateError = $this->getValidityPeriodError(self::$targetValidationDate);
            if (isset($dateError)) {
                return $this->fail($dateError, $count);
            }
        }
        $this->issuer = $signingCert;
        $this->issuer->caSeq ??= 0;
        $this->caSeq = $this->issuer->caSeq + 1;
        // an issuer that was downloaded earlier but that no longer validates leaves an error behind even if the one
        // that's downloaded in its place validates
        $this->validationError = null;
        return true;
    }

    /**
     * Gets the issuer identified via the authority info access extension
     *
     * See https://tools.ietf.org/html/rfc4325 for more info
     *
     * Returns the issuer if it issued this cert and validates against the CA store and null otherwise
     */
    private function testForIntermediate(int $count): ?self
    {
        $opts = $this->getExtension('id-pe-authorityInfoAccess');
        if (!isset($opts)) {
            return null;
        }
        if (!$opts['extnValue'] instanceof Constructed) {
            $this->fail(ValidationErrorReason::IssuerNotFound, $count, "id-pe-authorityInfoAccess couldn't be decoded");
            return null;
        }
        foreach ($opts['extnValue'] as $opt) {
            if ($opt['accessMethod'] == 'id-ad-caIssuers') {
                // accessLocation is a GeneralName. GeneralName fields support stuff like email addresses, IP addresses, LDAP,
                // etc, but we're only supporting URI's. URI's and LDAP are the only thing https://tools.ietf.org/html/rfc4325
                // discusses
                if (isset($opt['accessLocation']['uniformResourceIdentifier'])) {
                    $url = (string) $opt['accessLocation']['uniformResourceIdentifier'];
                    break;
                }
            }
        }

        if (!isset($url)) {
            return null;
        }

        // a previously downloaded issuer is validated again; if it no longer validates (eg. it's expired) it's
        // downloaded again, in case the server now has a different one
        if (isset(self::$fetchedIssuers[$url])) {
            $parent = self::$fetchedIssuers[$url];
            if ($this->validateFetchedIssuer($parent, $count, $url)) {
                return $parent;
            }
            unset(self::$fetchedIssuers[$url]);
        }

        // the fetches for a chain of issuers share one timeout
        if ($count === 0) {
            self::$urlFetchDeadline = hrtime(true) / 1e9 + self::$urlFetchTimeout;
        }
        $cert = self::fetchURL($url, self::$urlFetchDeadline);
        if (!isset($cert)) {
            // if a previously downloaded issuer no longer validates then why it doesn't is more useful
            if (!isset($this->validationError)) {
                $this->fail(ValidationErrorReason::IssuerNotFound, $count, "$url couldn't be downloaded");
            }
            return null;
        }

        /*
         "Conforming applications that support HTTP or FTP for accessing
          certificates MUST be able to accept .cer files and SHOULD be able
          to accept .p7c files." -- https://tools.ietf.org/html/rfc4325

         A .p7c file is 'a "certs-only" CMS message as specified in RFC 2797"'

         These are currently unsupported
        */
        $parent = self::load($cert);

        if (!$this->validateFetchedIssuer($parent, $count, $url)) {
            return null;
        }

        if (count(self::$fetchedIssuers) >= self::MAX_FETCHED_ISSUERS) {
            array_shift(self::$fetchedIssuers);
        }
        self::$fetchedIssuers[$url] = $parent;

        return $parent;
    }

    /**
     * Tests whether or not a downloaded issuer issued this cert and validates against the CA store
     */
    private function validateFetchedIssuer(self $parent, int $count, string $url): bool
    {
        // the downloaded certificate is going to be used as an issuer so it has to be a CA. isIssuerOf() only
        // checks basic constraints when it checks key usage
        if (self::$checkBasicConstraints) {
            $basicConstraints = $parent->getExtension('id-ce-basicConstraints')['extnValue'] ?? null;
            $cA = $basicConstraints instanceof Constructed ? $basicConstraints['cA'] : false;
            if (!($cA instanceof Boolean ? $cA->value : $cA)) {
                return $this->fail(ValidationErrorReason::IssuerNotFound, $count, "the certificate from $url isn't a CA");
            }
        }
        if (!$parent->isIssuerOf($this)) {
            return $this->fail(ValidationErrorReason::IssuerNotFound, $count, "the certificate from $url isn't the issuer");
        }
        $parent->issuer = null;
        if (!$parent->validateSignatureCountable(true, $count + 1)) {
            $this->validationError = $parent->validationError;
            return false;
        }
        return true;
    }

    /**
     * The first cert is the original CA cert and the last cert is the current cert
     * If the chain doesn't ultimately lead to a CA cert (or at least one that was imported
     * via ::addCA) then the array returned will be one long. Otherwise it'll be at least
     * two long.
     *
     * If you're trying to get the chain of a self signed cert that has a copy of itself
     * in the CA store then I guess you'll get a two element array back wherein the first
     * and last elements are the same.
     *
     * @return non-empty-list<X509>
     */
    public function getValidationChain(): array
    {
        // isset() instead of === null, as PHPStan does not see that validateSignature() sets $this->issuer
        if (!isset($this->issuer)) {
            $this->validateSignature();
            if (!isset($this->issuer)) {
                return [$this];
            }
        }
        $certs = [];
        $current = $this;
        while ($current->issuer) {
            array_unshift($certs, $current);
            if ($current->issuer === $current) {
                break;
            }
            $current = $current->issuer;
        }
        array_unshift($certs, $current);
        return $certs;
    }

    private function testPathLen(): bool
    {
        if (!self::$checkBasicConstraints) {
            return true;
        }
        $certs = $this->getValidationChain();
        $last = count($certs) - 1;
        for ($i = $last; $i > 0; $i--) {
            $cert = $certs[$i];
            $issuer = $cert->issuer;
            // the depth of the issuer, which is $certs[$i - 1]
            $depth = $last - $i + 1;
            $ext = $issuer->getExtension('id-ce-basicConstraints');
            if (isset($ext) && !$ext['extnValue'] instanceof Constructed) {
                return $this->fail(ValidationErrorReason::UndecodableExtension, $depth, 'id-ce-basicConstraints');
            }
            if (isset($ext['extnValue']['pathLenConstraint'])) {
                $pathLenConstraint = (int) ((string) $ext['extnValue']['pathLenConstraint']);
                if ($this->caSeq - $issuer->caSeq - 1 > $pathLenConstraint) {
                    return $this->fail(ValidationErrorReason::PathLengthExceeded, $depth, "the path length constraint is $pathLenConstraint");
                }
            }
        }
        return true;
    }

    private function testNameConstraints(): bool
    {
        if (!self::$checkNameConstraints) {
            return true;
        }
        $certs = $this->getValidationChain();
        $count = count($certs);
        for ($i = 0; $i < $count - 1; $i++) {
            $ext = $certs[$i]->getExtension('id-ce-nameConstraints');
            if (!isset($ext)) {
                continue;
            }
            $bases = $ext['extnValue'] instanceof Constructed ? self::getConstraintBases($ext['extnValue']) : null;
            if (!isset($bases)) {
                return $this->fail(ValidationErrorReason::UndecodableExtension, $count - 1 - $i, 'id-ce-nameConstraints');
            }
            for ($j = $i + 1; $j < $count; $j++) {
                $cert = $certs[$j];
                if ($cert === $certs[$i]) {
                    continue;
                }
                // self-issued certs that aren't the last one in the chain are exempt (RFC 5280 6.1.3 (b))
                $format = self::$strictDNComparison ? self::DN_ASN1 : self::DN_CANON;
                if ($j < $count - 1 && $cert->getIssuerDN($format) === $cert->getSubjectDN($format)) {
                    continue;
                }
                $names = $cert->getConstrainableNames();
                if (!isset($names)) {
                    return $this->fail(ValidationErrorReason::UndecodableExtension, $count - 1 - $j, 'id-ce-subjectAltName');
                }
                $violation = $cert->getNameConstraintViolation($bases, $names);
                if (isset($violation)) {
                    return $this->fail(ValidationErrorReason::NameConstraintViolation, $count - 1 - $j, $violation);
                }
            }
        }
        return true;
    }

    /**
     * Returns the bases of name constraints, as strings, grouped by subtree and by GeneralName type
     *
     * They're in the same form as the names from getConstrainableNames(). Returns null if an iPAddress
     * constraint couldn't be decoded.
     *
     * @return array<string, array<string, list<string>>>|null
     */
    private static function getConstraintBases(Constructed $constraints): ?array
    {
        $bases = [];
        foreach (['permittedSubtrees', 'excludedSubtrees'] as $kind) {
            $bases[$kind] = [];
            if (!isset($constraints[$kind])) {
                continue;
            }
            foreach ($constraints[$kind] as $subtree) {
                $type = $subtree['base']->index;
                $base = $subtree['base']->value;
                switch ($type) {
                    case 'dNSName':
                    case 'rfc822Name':
                        $base = (string) $base;
                        break;
                    case 'directoryName':
                        $base = self::formatDN($base, self::DN_CANON);
                        break;
                    case 'iPAddress':
                        // an address and a mask, from the decoding rule in mapInExtensions(). anything
                        // else stays an OCTET STRING
                        if (!is_array($base)) {
                            return null;
                        }
                        $base = inet_pton($base[0]) . inet_pton($base[1]);
                        break;
                    default:
                        // a constraint that can't be checked only matters if there are names of that type
                        $base = '';
                }
                $bases[$kind][$type][] = $base;
            }
        }
        return $bases;
    }

    /**
     * Returns the name that violates the name constraints, or null if none does
     *
     * @param array<string, array<string, list<string>>> $bases the bases from getConstraintBases()
     * @param array<string, list<string>> $names the names from getConstrainableNames()
     */
    private function getNameConstraintViolation(array $bases, array $names): ?string
    {
        foreach ($bases as $kind => $kindBases) {
            foreach ($kindBases as $type => $typeBases) {
                if (!isset($names[$type])) {
                    continue;
                }
                if (!in_array($type, ['dNSName', 'rfc822Name', 'directoryName', 'iPAddress'], true)) {
                    return "$type names can't be checked";
                }
                foreach ($names[$type] as $name) {
                    $matched = false;
                    foreach ($typeBases as $base) {
                        // a wildcard isn't within an excluded subtree like vault.example.com but validateURL() lets
                        // *.example.com stand for vault.example.com, so it's excluded if it matches the excluded host.
                        // see CVE-2025-61727 for the same issue in Go
                        if ($kind === 'excludedSubtrees' && $type === 'dNSName' && $this->wildcardMatchesHost($name, $base)) {
                            return self::formatConstrainableName($type, $name);
                        }
                        $result = self::nameMatchesConstraint($type, $name, $base);
                        if (!isset($result)) {
                            return self::formatConstrainableName($type, $name) . " couldn't be checked";
                        }
                        if ($result) {
                            $matched = true;
                            break;
                        }
                    }
                    if ($matched === ($kind === 'excludedSubtrees')) {
                        return self::formatConstrainableName($type, $name);
                    }
                }
            }
        }

        return null;
    }

    /**
     * Formats a name from getConstrainableNames() for an error message
     */
    private static function formatConstrainableName(string $type, string $name): string
    {
        if ($type === 'iPAddress') {
            $name = @inet_ntop($name) ?: bin2hex($name);
        }
        return "$type $name";
    }

    /**
     * Returns the names that name constraints apply to, as strings, grouped by GeneralName type
     *
     * directoryNames are in their canonical form and iPAddresses are binary. Names of the types that
     * aren't supported are empty strings since all that matters is whether there are any.
     *
     * @return array<string, list<string>>|null
     */
    private function getConstrainableNames(): ?array
    {
        $names = [];

        $subject = $this->getSubjectDN(self::DN_CANON);
        if ($subject !== '') {
            $names['directoryName'][] = $subject;
        }
        foreach ($this->getSubjectDNProps('emailAddress') as $email) {
            $names['rfc822Name'][] = (string) $email;
        }

        $san = $this->getExtension('id-ce-subjectAltName');
        if (isset($san)) {
            if (!$san['extnValue'] instanceof Constructed) {
                return null;
            }
            foreach ($san['extnValue'] as $generalName) {
                $type = $generalName->index;
                $value = $generalName->value;
                switch ($type) {
                    case 'dNSName':
                    case 'rfc822Name':
                        $value = (string) $value;
                        break;
                    case 'directoryName':
                        $value = self::formatDN($value, self::DN_CANON);
                        break;
                    case 'iPAddress':
                        // IPv4 and IPv6 addresses are strings. anything else stays an OCTET STRING
                        if (!is_string($value)) {
                            return null;
                        }
                        $value = inet_pton($value);
                        break;
                    default:
                        $value = '';
                }
                $names[$type][] = $value;
            }
        }

        // RFC 5280 doesn't apply dNSName constraints to the CN but validateURL() falls back to the CN,
        // wildcards and all, when there's no subjectAltName, so any CN that could match a host name
        // needs to be checked too. host names don't have whitespace in them and, outside of single
        // label names like localhost, they have at least one dot.
        if (!isset($names['dNSName'])) {
            foreach ($this->getSubjectDNProps('id-at-commonName') as $cn) {
                $cn = (string) $cn;
                if (str_contains($cn, '.') && !preg_match('#\s#', $cn)) {
                    $names['dNSName'][] = $cn;
                }
            }
        }

        return $names;
    }

    /**
     * Returns the domain of an email address, lowercased, or null if it isn't a valid mailbox
     *
     * Email addresses are notoriously hard to parse consistently. "Splitting the email atom:
     * exploiting parsers to bypass access controls" (Gareth Heyes, Black Hat USA 2024,
     * https://portswigger.net/research/splitting-the-email-atom) shows how parsers that disagree
     * about what domain an address is in can be used to bypass domain-based access controls.
     *
     * The rfc822Name and emailAddress values in a certificate are IA5Strings, so they're ASCII only,
     * which rules out tricks that rely on Unicode or Punycode, and RFC 5280 4.2.1.6 says an
     * rfc822Name is a "Mailbox" as defined in RFC 5321 4.1.2, so there's no display name, comment
     * or angle brackets either. Rather than trying to make sense of anything else, anything that
     * isn't a valid RFC 5321 Mailbox with a domain (address literals aren't supported) returns null.
     * An RFC 2047 encoded-word in the local part is still valid ASCII. The domain is whatever comes
     * after the @, even if some mail software decodes the local part and routes it elsewhere.
     */
    private static function extractDomainFromEmail(string $email): ?string
    {
        // RFC 5321 4.1.2
        $atext = "[a-z0-9!\\#$%&'*+/=?^_`{|}~-]";
        $dotString = "$atext+(?:\\.$atext+)*";
        $quotedString = '"(?:[\\x20\\x21\\x23-\\x5B\\x5D-\\x7E]|\\\\[\\x20-\\x7E])*"';
        $subDomain = '[a-z0-9](?:[a-z0-9-]*[a-z0-9])?';
        $domain = "$subDomain(?:\\.$subDomain)*";
        if (!preg_match("#^(?:$dotString|$quotedString)@($domain)\\z#i", $email, $matches)) {
            return null;
        }
        return strtolower($matches[1]);
    }

    /**
     * Tests whether or not a wildcard DNS name matches a host, the same way validateURL() does
     *
     * A constraint with a leading period is for the hosts in a domain and not a host itself. A wildcard only
     * stands for one label so the ones in a domain that it can match are within the subtree anyway
     */
    private function wildcardMatchesHost(string $name, string $host): bool
    {
        $host = rtrim($host, '.');
        return str_contains($name, '*') && $host !== '' && $host[0] !== '.' && $this->matchesWildcard($name, $host);
    }

    private static function nameMatchesConstraint(string $type, string $name, string $base): ?bool
    {
        switch ($type) {
            case 'dNSName':
                $name = rtrim(strtolower($name), '.');
                $base = rtrim(strtolower($base), '.');
                if ($base === '') {
                    return true;
                }
                if ($base[0] === '.') {
                    return str_ends_with($name, $base);
                }
                return $name === $base || str_ends_with($name, '.' . $base);
            case 'rfc822Name':
                // a name that isn't a valid mailbox fails the constraint rather than being guessed at
                $domain = self::extractDomainFromEmail($name);
                if (!isset($domain)) {
                    return null;
                }
                // a constraint with an @ in it is a particular mailbox (RFC 5280 4.2.1.10). the local
                // part is compared as is and the domain is compared case insensitively
                if (str_contains($base, '@')) {
                    $baseDomain = self::extractDomainFromEmail($base);
                    if (!isset($baseDomain)) {
                        return null;
                    }
                    $local = substr($name, 0, -strlen($domain) - 1);
                    $baseLocal = substr($base, 0, -strlen($baseDomain) - 1);
                    return $local === $baseLocal && $domain === $baseDomain;
                }
                // otherwise it's either a host or, with a leading period, any host in a domain
                $base = strtolower($base);
                if ($base === '') {
                    return true;
                }
                return $base[0] === '.' ? str_ends_with($domain, $base) : $domain === $base;
            case 'directoryName':
                return str_starts_with($name, $base);
            case 'iPAddress':
                // $base is the address followed by the mask
                if (strlen($base) !== 2 * strlen($name)) {
                    return false;
                }
                $mask = substr($base, strlen($name));
                return ($name & $mask) === (substr($base, 0, strlen($name)) & $mask);
        }
        return null;
    }

    /**
     * The host is resolved once and the connection is pinned to that IP. A fetch
     * callback registered via setURLFetchCallback() judges the resolved IP and must
     * approve it for the fetch to proceed; with no callback registered, no fetch
     * happens at all. This is the secure default that replaces disableURLFetch().
     * Redirects are intentionally NOT followed, so a permitted host cannot bounce
     * the fetch to an ungated internal address.
     */
    private static function fetchURL(string $url, ?float $deadline = null): ?string
    {
        // looking up the host and asking the callback count against the timeout too
        $now = hrtime(true) / 1e9;
        $deadline ??= $now + self::$urlFetchTimeout;
        if ($now >= $deadline) {
            return null;
        }

        $parts = parse_url($url);
        if ($parts === false || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }
        $host = $parts['host'];
        $port = $parts['port'] ?? 80;

        // parse_url() leaves the brackets around IPv6 addresses
        $literal = str_starts_with($host, '[') ? substr($host, 1, -1) : $host;
        if (filter_var($literal, FILTER_VALIDATE_IP)) {
            $ip = $literal;
        } else {
            $records = dns_get_record($host, DNS_A | DNS_AAAA);
            if (!$records) {
                return null;
            }
            $ip = $records[0]['ip'] ?? $records[0]['ipv6'] ?? null;
            if ($ip === null) {
                return null;
            }
        }

        // connecting to an IPv4-mapped IPv6 address (::ffff:0:0/96) connects to the IPv4 address in it, so the callback
        // is given that IPv4 address instead. PHP's FILTER_FLAG_NO_PRIV_RANGE and FILTER_FLAG_NO_RES_RANGE don't
        // recognize IPv4-mapped addresses so a callback using them would otherwise let ::ffff:127.0.0.1 or
        // ::ffff:169.254.169.254 through
        $packed = inet_pton($ip);
        if ($packed !== false && strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xFF\xFF")) {
            $ip = inet_ntop(substr($packed, 12));
        }

        if (!(self::$urlFetchCallback)($host, $ip, $port, $parts['scheme'])) {
            return null;
        }

        $target = str_contains($ip, ':') ? "[$ip]" : $ip;

        switch ($parts['scheme']) {
            case 'http':
                // as in SSH2, no single wait is longer than an hour, so that an INF timeout still
                // converts to a valid socket timeout
                $timeout = min($deadline - hrtime(true) / 1e9, 3600);
                if ($timeout <= 0) {
                    return null;
                }
                $fsock = @fsockopen($target, $port, $errno, $errstr, min(self::$urlFetchConnectTimeout, $timeout));
                if (!$fsock) {
                    return null;
                }
                $path = $parts['path'] ?? '/';
                if (isset($parts['query'])) {
                    $path .= '?' . $parts['query'];
                }
                // the Host header has the URL's port too, when it names one (RFC 7230 section 5.4)
                $authority = isset($parts['port']) ? "$host:$port" : $host;
                fwrite($fsock, "GET $path HTTP/1.0\r\nHost: $authority\r\nConnection: close\r\n\r\n");

                // read the whole response, giving up once it takes too long or gets too big
                $response = '';
                while (!feof($fsock)) {
                    $timeout = min($deadline - hrtime(true) / 1e9, 3600);
                    if ($timeout <= 0) {
                        return null;
                    }
                    stream_set_timeout($fsock, (int) $timeout, (int) (1000000 * ($timeout - (int) $timeout)));
                    $temp = fread($fsock, 1024);
                    $meta = stream_get_meta_data($fsock);
                    // on Windows, PHP 8.3+ says a read timed out when it returned buffered data and
                    // nothing more had come in (https://github.com/php/php-src/issues/25148), so a
                    // read has only timed out when it got nothing
                    if ($temp === false || ($temp === '' && $meta['timed_out'])) {
                        return null;
                    }
                    $response .= $temp;
                    if (strlen($response) > self::$urlFetchMaxSize) {
                        return null;
                    }
                    // anything but a 200 can be turned down as soon as the status line is in
                    if (str_contains($response, "\r\n") && (!preg_match('#^HTTP/1\.\d (\d{3})#', $response, $matches) || $matches[1] != '200')) {
                        return null;
                    }
                }

                // the headers end with an empty line
                $pos = strpos($response, "\r\n\r\n");
                if ($pos === false) {
                    return null;
                }
                $data = substr($response, $pos + 4);
                break;
            // TODO: support ftp and ldap
            default:
                return null; // fail closed on unhandled schemes
        }

        return $data;
    }

    /**
     * Sets the function that's called to check whether or not a certificate is revoked
     *
     * It's called with the URL of the CRL, the serial number of the certificate and the certificate and should
     * return true if the certificate is revoked
     */
    public static function setCRLLookupCallback(\Closure $func): void
    {
        self::$inCRLFunction = $func;
    }

    public static function setURLFetchCallback(\Closure $func): void
    {
        self::$urlFetchCallback = $func;
    }

    /**
     * Sets how long to wait for a URL fetch to connect, in seconds
     *
     * Defaults to 5 seconds, or less when less of setURLFetchTimeout()'s time is left.
     */
    public static function setURLFetchConnectTimeout(int|float $timeout): void
    {
        self::$urlFetchConnectTimeout = $timeout;
    }

    /**
     * Sets how long a URL fetch can take, in seconds
     *
     * Covers the whole request, from looking up the host to reading the response,
     * and when a fetched issuer needs its own issuer fetched, that fetch only gets
     * the time that's left. Host name lookups can't be cut short, though, so a
     * slow DNS server can still make a fetch take longer. Defaults to 10 seconds.
     * With INF there's no limit, apart from giving up on a server that sends
     * nothing for an hour.
     */
    public static function setURLFetchTimeout(int|float $timeout): void
    {
        self::$urlFetchTimeout = $timeout;
    }

    /**
     * Sets the largest response a URL fetch accepts, in bytes
     *
     * Covers the headers as well as the certificate. Defaults to 64 KB.
     */
    public static function setURLFetchMaxSize(int $size): void
    {
        self::$urlFetchMaxSize = $size;
    }
}
