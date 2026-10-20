<?php

/**
 * PKCS#8 Formatted Key Handler
 *
 * PHP version 8.1+
 *
 * Used by PHP's openssl_public_encrypt() and openssl's rsautl (when -pubin is set)
 *
 * Processes keys with the following headers:
 *
 * -----BEGIN ENCRYPTED PRIVATE KEY-----
 * -----BEGIN PRIVATE KEY-----
 * -----BEGIN PUBLIC KEY-----
 *
 * Analogous to ssh-keygen's pkcs8 format (as specified by -m). Although PKCS8
 * is specific to private keys it's basically creating a DER-encoded wrapper
 * for keys. This just extends that same concept to public keys (much like ssh-keygen)
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\Common\Formats\Keys;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\Traits\ASN1AlgorithmIdentifier;
use phpseclib4\Exception\{
    PasswordNeededException,
    UnexpectedValueException,
    UnsupportedAlgorithmException
};
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\{Element, Maps};
use phpseclib4\File\ASN1\Types\{BaseType, ExplicitNull};

use function array_combine;
use function bin2hex;
use function chunk_split;
use function in_array;
use function is_array;
use function is_string;
use function str_contains;
use function substr;

/**
 * PKCS#8 Formatted Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class PKCS8 extends PKCS
{
    use ASN1AlgorithmIdentifier;

    /**
     * @var string|list<string>
     */
    public const OID_NAME = '';

    /**
     * @var string|list<string>
     */
    public const OID_VALUE = '';

    private static bool $oidsLoaded = false;

    /**
     * Binary key flag
     */
    private static bool $binary = false;

    /** @var array<class-string, true> */
    private static array $childOIDsLoaded = [];

    private static function initialize_static_variables(): void
    {
        if (!isset(self::$childOIDsLoaded[static::class])) {
            if (static::OID_NAME !== '') {
                ASN1::loadOIDs(
                    is_array(static::OID_NAME) ?
                        array_combine(static::OID_NAME, static::OID_VALUE) :
                        [(string) static::OID_NAME => static::OID_VALUE]
                );
            }
            self::$childOIDsLoaded[static::class] = true;
        }
        if (!self::$oidsLoaded) {
            ASN1::loadOIDs('PKCS8');
            self::$oidsLoaded = true;
        }
    }

    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     version: ASN1\Types\Integer,
     *     privateKeyAlgorithm: array{algorithm: ASN1\Types\OID, parameters?: Element},
     *     privateKey: ASN1\Types\OctetString,
     *     attributes?: list<array{type: ASN1\Types\OID, value: list<Element|BaseType>}>,
     *     publicKey?: string,
     *     meta?: array{
     *         algorithm: string,
     *         cipher?: ASN1\Types\OID,
     *         keyDerivationFunc?: ASN1\Types\OID,
     *         prf?: ASN1\Types\OID|string,
     *     },
     * }|array{
     *     publicKeyAlgorithm: array{algorithm: ASN1\Types\OID, parameters?: Element},
     *     publicKey: string,
     * }
     */
    protected static function load(
        #[\SensitiveParameter] string $key,
        #[\SensitiveParameter] ?string $password = null
    ): array {
        $isPublic = str_contains($key, 'PUBLIC');
        $isPrivate = str_contains($key, 'PRIVATE');

        $decoded = self::preParse($key);

        $meta = [];

        try {
            $decrypted = ASN1::map($decoded, Maps\EncryptedPrivateKeyInfo::MAP)->toArray(); // @phpstan-ignore method.notFound
        } catch (\Exception) {
            $decrypted = false;
        }

        if (is_array($decrypted)) {
            if (!isset($password)) {
                throw new PasswordNeededException('Key is encrypted but no password has been provided');
            }
            $cipher = self::getCryptoObjectFromAlgorithmIdentifier($decrypted['encryptionAlgorithm'], $password);
            $meta = $cipher->getMetaData('meta');
            $key = $cipher->decrypt((string) $decrypted['encryptedData']);
            $decoded = ASN1::decodeBER($key);
        }

        try {
            $private = ASN1::map($decoded, Maps\OneAsymmetricKey::MAP)->toArray(); // @phpstan-ignore method.notFound
        } catch (\Exception) {
            $private = false;
        }
        if (is_array($private)) {
            if ($isPublic) {
                throw new UnexpectedValueException('Human readable string claims public key but DER encoded string claims private key');
            }

            if (isset($private['privateKeyAlgorithm']['parameters']) && !$private['privateKeyAlgorithm']['parameters'] instanceof ASN1\Element) {
                $private['privateKeyAlgorithm']['parameters'] = new ASN1\Element($private['privateKeyAlgorithm']['parameters']->getEncoded());
            }
            if (is_array(static::OID_NAME)) {
                if (!in_array($private['privateKeyAlgorithm']['algorithm'], static::OID_NAME)) {
                    throw new UnsupportedAlgorithmException($private['privateKeyAlgorithm']['algorithm'] . ' is not a supported key type');
                }
            } else {
                if ($private['privateKeyAlgorithm']['algorithm'] != static::OID_NAME) {
                    throw new UnsupportedAlgorithmException('Only ' . static::OID_NAME . ' keys are supported; this is a ' . $private['privateKeyAlgorithm']['algorithm'] . ' key');
                }
            }
            if (isset($private['publicKey'])) {
                $private['publicKey'] = (string) $private['publicKey'];
                if ($private['publicKey'][0] !== "\0") {
                    throw new UnexpectedValueException('The first byte of the public key should be null - not ' . bin2hex($private['publicKey'][0]));
                }
                $private['publicKey'] = substr($private['publicKey'], 1);
            }
            return $private + $meta;
        }

        // EncryptedPrivateKeyInfo and PublicKeyInfo have largely identical "signatures". the only difference
        // is that the former has an octet string and the later has a bit string. the first byte of a bit
        // string represents the number of bits in the last byte that are to be ignored but, currently,
        // bit strings wanting a non-zero amount of bits trimmed are not supported
        try {
            $public = ASN1::map($decoded, Maps\PublicKeyInfo::MAP)->toArray(); // @phpstan-ignore method.notFound
        } catch (\Exception) {
            $public = false;
        }

        if (is_array($public)) {
            if ($isPrivate) {
                throw new UnexpectedValueException('Human readable string claims private key but DER encoded string claims public key');
            }

            if (((string) $public['publicKey'])[0] !== "\0") {
                throw new UnexpectedValueException('The first byte of the public key should be null - not ' . bin2hex($public['publicKey'][0]));
            }
            if (is_array(static::OID_NAME)) {
                if (!in_array($public['publicKeyAlgorithm']['algorithm'], static::OID_NAME)) {
                    throw new UnsupportedAlgorithmException($public['publicKeyAlgorithm']['algorithm'] . ' is not a supported key type');
                }
            } else {
                if ($public['publicKeyAlgorithm']['algorithm'] != static::OID_NAME) {
                    throw new UnsupportedAlgorithmException('Only ' . static::OID_NAME . ' keys are supported; this is a ' . $public['publicKeyAlgorithm']['algorithm'] . ' key');
                }
            }
            if (isset($public['publicKeyAlgorithm']['parameters']) && !$public['publicKeyAlgorithm']['parameters'] instanceof ASN1\Element) {
                $public['publicKeyAlgorithm']['parameters'] = new ASN1\Element($public['publicKeyAlgorithm']['parameters']->getEncoded());
            }
            $public['publicKey'] = substr((string) $public['publicKey'], 1);
            return $public;
        }

        throw new UnexpectedValueException('Unable to parse using either OneAsymmetricKey or PublicKeyInfo ASN1 maps');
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
     * Wrap a private key appropriately
     *
     * @param array{
     *     binary?: bool,
     *     encryptionAlgorithm?: string,
     *     encryptionScheme?: string,
     *     PRF?: string,
     *     iterationCount?: int,
     *     ...
     * } $options
     */
    protected static function wrapPrivateKey(
        #[\SensitiveParameter] string $key,
        Element|BaseType|null $params = new ExplicitNull(),
        #[\SensitiveParameter] ?string $password = null,
        ?string $oid = null,
        array $options = []
    ): string {
        self::initialize_static_variables();

        $key = [
            'version' => 'v1',
            'privateKeyAlgorithm' => [
                'algorithm' => is_string(static::OID_NAME) ? static::OID_NAME : $oid,
             ],
            'privateKey' => $key,
        ];
        // ML-DSA keys pass null for $params since their AlgorithmIdentifier has no parameters (RFC 9881)
        if (isset($params) && !in_array($oid, ['id-Ed25519', 'id-Ed448', 'id-X25519', 'id-X448'], true)) {
            $key['privateKeyAlgorithm']['parameters'] = $params;
        }
        // TODO: support these. $attr and $publicKey would need to be passed in and $publicKey, being a
        // BIT STRING, would need to start with a null byte:
        //if (!empty($attr)) {
        //    $key['attributes'] = $attr;
        //}
        //if (!empty($publicKey)) {
        //    $key['version'] = 'v2';
        //    $key['publicKey'] = $publicKey;
        //}
        $key = ASN1::encodeDER($key, Maps\OneAsymmetricKey::MAP);
        if (isset($password)) {
            $crypto = self::getCryptoObjectFromParams($password, $options);
            $key = $crypto->encrypt($key);

            $key = [
                'encryptionAlgorithm' => $crypto->getMetaData('algorithmIdentifier'),
                'encryptedData' => $key,
            ];

            $key = ASN1::encodeDER($key, Maps\EncryptedPrivateKeyInfo::MAP);

            if ($options['binary'] ?? self::$binary) {
                return $key;
            }

            return "-----BEGIN ENCRYPTED PRIVATE KEY-----\r\n" .
                   chunk_split(Strings::base64_encode($key), 64) .
                   "-----END ENCRYPTED PRIVATE KEY-----";
        }

        if ($options['binary'] ?? self::$binary) {
            return $key;
        }

        return "-----BEGIN PRIVATE KEY-----\r\n" .
               chunk_split(Strings::base64_encode($key), 64) .
               "-----END PRIVATE KEY-----";
    }

    /**
     * Wrap a public key appropriately
     *
     * @param array{binary?: bool, ...} $options
     */
    protected static function wrapPublicKey(
        string $key,
        Element|BaseType|null $params = new ExplicitNull(),
        ?string $oid = null,
        array $options = []
    ): string {
        self::initialize_static_variables();

        $key = [
            'publicKeyAlgorithm' => [
                'algorithm' => is_string(static::OID_NAME) ? static::OID_NAME : $oid,
            ],
            'publicKey' => "\0" . $key,
        ];

        if (isset($params) && !in_array($oid, ['id-Ed25519', 'id-Ed448', 'id-X25519', 'id-X448'], true)) {
            $key['publicKeyAlgorithm']['parameters'] = $params;
        }

        $key = ASN1::encodeDER($key, Maps\PublicKeyInfo::MAP);

        if ($options['binary'] ?? self::$binary) {
            return $key;
        }

        return "-----BEGIN PUBLIC KEY-----\r\n" .
               chunk_split(Strings::base64_encode($key), 64) .
               "-----END PUBLIC KEY-----";
    }

    /**
     * Perform some preliminary parsing of the key
     *
     * @return array{
     *     start: int,
     *     headerlength: int,
     *     length?: ?int,
     *     type: int,
     *     constant?: int,
     *     content: Element|BaseType|string,
     * }
     */
    private static function preParse(#[\SensitiveParameter] string $key): array
    {
        self::initialize_static_variables();

        if (self::$format !== self::MODE_DER) {
            try {
                $decoded = ASN1::extractBER($key);
                $key = $decoded;
            } catch (\Exception $e) {
                if (self::$format === self::MODE_PEM) {
                    throw $e;
                }
            }
        }

        return ASN1::decodeBER($key);
    }

    /**
     * Returns the encryption parameters used by the key
     *
     * @return array{
     *     algorithm: ASN1\Types\OID,
     *     parameters?: Element|array{
     *         keyDerivationFunc: array{
     *             algorithm: ASN1\Types\OID,
     *             parameters?: Element|array{
     *                 salt: ASN1\Types\OctetString,
     *                 iterationCount: ASN1\Types\Integer,
     *                 keyLength?: ASN1\Types\Integer,
     *                 prf?: array{algorithm: ASN1\Types\OID, parameters?: Element|BaseType},
     *             },
     *         },
     *         encryptionScheme: array{algorithm: ASN1\Types\OID, parameters?: Element|BaseType},
     *     },
     * }
     */
    public static function extractEncryptionAlgorithm(#[\SensitiveParameter] string $key): array
    {
        $decoded = self::preParse($key);

        $r = ASN1::map($decoded, Maps\EncryptedPrivateKeyInfo::MAP)->toArray(); // @phpstan-ignore method.notFound

        if ($r['encryptionAlgorithm']['algorithm'] == 'id-PBES2') {
            $decoded = ASN1::decodeBER((string) $r['encryptionAlgorithm']['parameters']);
            $r['encryptionAlgorithm']['parameters'] = ASN1::map($decoded, Maps\PBES2params::MAP)->toArray(); // @phpstan-ignore method.notFound

            $kdf = &$r['encryptionAlgorithm']['parameters']['keyDerivationFunc'];
            switch ($kdf['algorithm']) {
                case 'id-PBKDF2':
                    $decoded = ASN1::decodeBER((string) $kdf['parameters']);
                    $kdf['parameters'] = ASN1::map($decoded, Maps\PBKDF2params::MAP)->toArray(); // @phpstan-ignore method.notFound
            }
        }

        return $r['encryptionAlgorithm'];
    }
}
