<?php

/**
 * PKCS#8 Formatted RSA-PSS Key Handler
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
 * Analogous to "openssl genpkey -algorithm rsa-pss".
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2019-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\RSA\Formats\Keys;

use SensitiveParameter;
use phpseclib4\Crypt\Common\Formats\Keys\PKCS8 as Progenitor;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\{Element, Maps};
use phpseclib4\Math\BigInteger;

use function str_contains;
use function str_replace;

/**
 * PKCS#8 Formatted RSA-PSS Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class PSS extends Progenitor
{
    /**
     * OID Name
     *
     * @var string
     */
    public const OID_NAME = 'id-RSASSA-PSS';

    /**
     * OID Value
     *
     * @var string
     */
    public const OID_VALUE = '1.2.840.113549.1.1.10';

    /**
     * OIDs loaded
     */
    private static bool $oidsLoaded = false;

    /**
     * Initialize static variables
     */
    private static function initialize_static_variables(): void
    {
        if (!self::$oidsLoaded) {
            ASN1::loadOIDs('Hashes');
            self::$oidsLoaded = true;
        }
    }

    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     isPublicKey: bool,
     *     modulus: BigInteger,
     *     publicExponent: BigInteger,
     *     privateExponent?: BigInteger,
     *     primes?: array<int, BigInteger>,
     *     exponents?: array<int, BigInteger>,
     *     coefficients?: array<int, BigInteger>,
     *     hash: string,
     *     MGFHash: string,
     *     saltLength?: int,
     *     meta?: array{
     *         algorithm: string,
     *         cipher?: ASN1\Types\OID,
     *         keyDerivationFunc?: ASN1\Types\OID,
     *         prf?: ASN1\Types\OID|string,
     *     },
     * }
     */
    public static function load(
        #[SensitiveParameter] string $key,
        #[SensitiveParameter] ?string $password = null
    ): array {
        self::initialize_static_variables();

        $components = match (true) {
            str_contains($key, 'PUBLIC') => ['isPublicKey' => true],
            str_contains($key, 'PRIVATE') => ['isPublicKey' => false],
            default => []
        };

        $key = parent::load($key, $password);

        if (isset($key['privateKey'])) {
            $components['isPublicKey'] ??= false;
            $type = 'private';
        } else {
            $components['isPublicKey'] ??= true;
            $type = 'public';
        }

        $result = $components + PKCS1::load((string) $key[$type . 'Key']);

        if (isset($key[$type . 'KeyAlgorithm']['parameters'])) {
            $decoded = ASN1::decodeBER((string) $key[$type . 'KeyAlgorithm']['parameters']);
            $params = ASN1::map($decoded, Maps\RSASSA_PSS_params::MAP);
        } else {
            /** @var array<string, mixed> $params */
            $params = [];
        }

        if (isset($params['maskGenAlgorithm']['parameters'])) {
            $decoded = ASN1::decodeBER((string) $params['maskGenAlgorithm']['parameters']);
            $params['maskGenAlgorithm']['parameters'] = ASN1::map($decoded, Maps\HashAlgorithm::MAP);
        } else {
            $params['maskGenAlgorithm'] = [
                'algorithm' => 'id-mgf1',
                'parameters' => ['algorithm' => 'id-sha1'],
            ];
        }

        $params['hashAlgorithm']['algorithm'] ??= 'id-sha1';

        $result['hash'] = str_replace('id-', '', (string) $params['hashAlgorithm']['algorithm']);
        $result['MGFHash'] = str_replace('id-', '', (string) $params['maskGenAlgorithm']['parameters']['algorithm']);
        if (isset($params['saltLength'])) {
            $result['saltLength'] = (int) "$params[saltLength]";
        }

        if (isset($key['meta'])) {
            $result['meta'] = $key['meta'];
        }

        return $result;
    }

    /**
     * Convert a private key to the appropriate format.
     *
     * @param array<int, BigInteger> $primes
     * @param array<int, BigInteger> $exponents
     * @param array<int, BigInteger> $coefficients
     * @param array{
     *     hash?: string,
     *     MGFHash?: string,
     *     saltLength?: int,
     *     binary?: bool,
     *     encryptionAlgorithm?: string,
     *     encryptionScheme?: string,
     *     PRF?: string,
     *     iterationCount?: int,
     *     ...
     * } $options
     */
    public static function savePrivateKey(
        BigInteger $n,
        BigInteger $e,
        #[SensitiveParameter] BigInteger $d,
        #[SensitiveParameter] array $primes,
        #[SensitiveParameter] array $exponents,
        #[SensitiveParameter] array $coefficients,
        #[SensitiveParameter] ?string $password = null,
        array $options = []
    ): string {
        self::initialize_static_variables();

        $key = PKCS1::savePrivateKey($n, $e, $d, $primes, $exponents, $coefficients);
        $key = ASN1::extractBER($key);
        $params = self::savePSSParams($options);
        return self::wrapPrivateKey(
            key: $key,
            params: $params,
            password: $password,
            options: $options
        );
    }

    /**
     * Convert a public key to the appropriate format
     *
     * @param array{
     *     hash?: string,
     *     MGFHash?: string,
     *     saltLength?: int,
     *     binary?: bool,
     *     ...
     * } $options
     */
    public static function savePublicKey(BigInteger $n, BigInteger $e, array $options = []): string
    {
        self::initialize_static_variables();

        $key = PKCS1::savePublicKey($n, $e);
        $key = ASN1::extractBER($key);
        $params = self::savePSSParams($options);
        return self::wrapPublicKey(
            key: $key,
            params: $params,
            options: $options
        );
    }

    /**
     * Encodes PSS parameters
     *
     * @param array{hash?: string, MGFHash?: string, saltLength?: int, ...} $options
     */
    public static function savePSSParams(array $options): Element
    {
        /*
         The trailerField field is an integer.  It provides
         compatibility with IEEE Std 1363a-2004 [P1363A].  The value
         MUST be 1, which represents the trailer field with hexadecimal
         value 0xBC.  Other trailer fields, including the trailer field
         composed of HashID concatenated with 0xCC that is specified in
         IEEE Std 1363a, are not supported.  Implementations that
         perform signature generation MUST omit the trailerField field,
         indicating that the default trailer field value was used.
         Implementations that perform signature validation MUST
         recognize both a present trailerField field with value 1 and an
         absent trailerField field.

         source: https://tools.ietf.org/html/rfc4055#page-9
        */
        $params = [
            'trailerField' => new BigInteger(1),
        ];
        if (isset($options['hash'])) {
            $params['hashAlgorithm']['algorithm'] = 'id-' . str_replace('-', '/', $options['hash']);
        }
        if (isset($options['MGFHash'])) {
            $temp = ['algorithm' => 'id-' . str_replace('-', '/', $options['MGFHash'])];
            $temp = ASN1::encodeDER($temp, Maps\HashAlgorithm::MAP);
            $params['maskGenAlgorithm'] = [
                'algorithm' => 'id-mgf1',
                'parameters' => new ASN1\Element($temp),
            ];
        }
        if (isset($options['saltLength'])) {
            $params['saltLength'] = new BigInteger($options['saltLength']);
        }

        return new ASN1\Element(ASN1::encodeDER($params, Maps\RSASSA_PSS_params::MAP));
    }
}
