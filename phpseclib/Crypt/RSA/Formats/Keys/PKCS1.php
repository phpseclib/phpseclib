<?php

/**
 * PKCS#1 Formatted RSA Key Handler
 *
 * PHP version 8.1+
 *
 * Used by File/X509.php
 *
 * Processes keys with the following headers:
 *
 * -----BEGIN RSA PRIVATE KEY-----
 * -----BEGIN RSA PUBLIC KEY-----
 *
 * Analogous to ssh-keygen's pem format (as specified by -m)
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2015-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\RSA\Formats\Keys;

use Exception;
use SensitiveParameter;
use phpseclib4\Crypt\Common\Formats\Keys\PKCS1 as Progenitor;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Maps;
use phpseclib4\Math\BigInteger;

use function count;
use function is_array;
use function str_contains;

/**
 * PKCS#1 Formatted RSA Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class PKCS1 extends Progenitor
{
    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     isPublicKey: bool,
     *     isPrivateKey?: false,
     *     modulus: BigInteger|ASN1\MalformedData,
     *     publicExponent: BigInteger|ASN1\MalformedData,
     *     privateExponent?: BigInteger|ASN1\MalformedData,
     *     primes?: array<int, BigInteger|ASN1\MalformedData>,
     *     exponents?: array<int, BigInteger|ASN1\MalformedData>,
     *     coefficients?: array<int, BigInteger|ASN1\MalformedData>,
     * }
     */
    public static function load(
        #[SensitiveParameter] string $key,
        #[SensitiveParameter] ?string $password = null
    ): array {
        $components = match (true) {
            str_contains($key, 'PUBLIC') => ['isPublicKey' => true],
            str_contains($key, 'PRIVATE') => ['isPrivateKey' => false],
            default => []
        };

        $key = parent::loadHelper($key, $password);

        $decoded = ASN1::decodeBER($key);

        try {
            $key = ASN1::map($decoded, Maps\RSAPrivateKey::MAP)->toArray(); // @phpstan-ignore method.notFound
        } catch (Exception) {
            $key = null;
        }
        if (is_array($key)) {
            $components += [
                'modulus' => $key['modulus'],
                'publicExponent' => $key['publicExponent'],
                'privateExponent' => $key['privateExponent'],
                'primes' => [1 => $key['prime1'], $key['prime2']],
                'exponents' => [1 => $key['exponent1'], $key['exponent2']],
                'coefficients' => [2 => $key['coefficient']],
            ];
            if ($key['version'] == 'multi') {
                foreach ($key['otherPrimeInfos'] as $primeInfo) {
                    $components['primes'][] = $primeInfo['prime'];
                    $components['exponents'][] = $primeInfo['exponent'];
                    $components['coefficients'][] = $primeInfo['coefficient'];
                }
            }
            $components['isPublicKey'] ??= false;
            return $components;
        }

        $key = ASN1::map($decoded, Maps\RSAPublicKey::MAP)->toArray(); // @phpstan-ignore method.notFound

        $components['isPublicKey'] ??= true;

        $components += $key;
        foreach ($components as &$val) {
            if ($val instanceof BigInteger) {
                $val = self::makePositive($val);
            }
            if (is_array($val)) {
                foreach ($val as &$subval) {
                    if ($subval instanceof BigInteger) {
                        $subval = self::makePositive($subval);
                    }
                }
            }
        }

        return $components + $key;
    }

    /**
     * Convert a private key to the appropriate format.
     *
     * @param array<int, BigInteger> $primes
     * @param array<int, BigInteger> $exponents
     * @param array<int, BigInteger> $coefficients
     * @param array{encryptionAlgorithm?: string, ...} $options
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
        $num_primes = count($primes);
        $key = [
            'version' => $num_primes === 2 ? 'two-prime' : 'multi',
            'modulus' => $n,
            'publicExponent' => $e,
            'privateExponent' => $d,
            'prime1' => $primes[1],
            'prime2' => $primes[2],
            'exponent1' => $exponents[1],
            'exponent2' => $exponents[2],
            'coefficient' => $coefficients[2],
        ];
        for ($i = 3; $i <= $num_primes; $i++) {
            $key['otherPrimeInfos'][] = [
                'prime' => $primes[$i],
                'exponent' => $exponents[$i],
                'coefficient' => $coefficients[$i],
            ];
        }

        $key = ASN1::encodeDER($key, Maps\RSAPrivateKey::MAP);

        return self::wrapPrivateKey($key, 'RSA', $password, $options);
    }

    /**
     * Convert a public key to the appropriate format
     *
     * @param array<string, mixed> $options
     */
    public static function savePublicKey(BigInteger $n, BigInteger $e, array $options = []): string
    {
        $key = [
            'modulus' => $n,
            'publicExponent' => $e,
        ];

        $key = ASN1::encodeDER($key, Maps\RSAPublicKey::MAP);

        return self::wrapPublicKey($key, 'RSA');
    }

    /**
     * Negative numbers make no sense in RSA so convert them to positiveAdd commentMore actions
     */
    private static function makePositive(BigInteger $x): BigInteger
    {
        return $x->isNegative() ?
            new BigInteger($x->toBytes(true), 256) :
            $x;
    }
}
