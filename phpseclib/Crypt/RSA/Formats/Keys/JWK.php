<?php

/**
 * JSON Web Key (RFC7517) Formatted RSA Handler
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2022-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\RSA\Formats\Keys;

use SensitiveParameter;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\Formats\Keys\JWK as Progenitor;
use phpseclib4\Exception\{InvalidArgumentException, UnexpectedValueException};
use phpseclib4\Math\BigInteger;

use function count;
use function is_string;

/**
 * JWK Formatted RSA Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class JWK extends Progenitor
{
    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     modulus: BigInteger,
     *     publicExponent: BigInteger,
     *     privateExponent: BigInteger,
     *     primes: array{1: BigInteger, 2: BigInteger},
     *     exponents: array{1: BigInteger, 2: BigInteger},
     *     coefficients: array{2: BigInteger},
     *     isPublicKey: false,
     * }|array{
     *     modulus: BigInteger,
     *     publicExponent: BigInteger,
     *     isPublicKey: true,
     * }
     */
    public static function load(
        #[SensitiveParameter] string $key,
        #[SensitiveParameter] ?string $password = null
    ): array {
        $key = parent::loadHelper($key);

        if ($key->kty != 'RSA') {
            throw new UnexpectedValueException('Only RSA JWK keys are supported');
        }

        $count = $publicCount = 0;
        $vars = ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'];
        foreach ($vars as $var) {
            if (!isset($key->{$var}) || !is_string($key->{$var})) {
                continue;
            }
            $count++;
            $value = new BigInteger(Strings::base64url_decode($key->{$var}), 256);
            switch ($var) {
                case 'n':
                    $publicCount++;
                    $components['modulus'] = $value;
                    break;
                case 'e':
                    $publicCount++;
                    $components['publicExponent'] = $value;
                    break;
                case 'd':
                    $components['privateExponent'] = $value;
                    break;
                case 'p':
                    $components['primes'][1] = $value;
                    break;
                case 'q':
                    $components['primes'][2] = $value;
                    break;
                case 'dp':
                    $components['exponents'][1] = $value;
                    break;
                case 'dq':
                    $components['exponents'][2] = $value;
                    break;
                case 'qi':
                    $components['coefficients'][2] = $value;
            }
        }

        if ($count === count($vars)) {
            // @phpstan-ignore variable.undefined ($count reaching 8 means every loop iteration above assigned a $components entry.)
            return $components + ['isPublicKey' => false];
        }

        if ($count === 2 && $publicCount === 2) {
            // @phpstan-ignore variable.undefined ($publicCount reaching 2 means both the 'n' and 'e' arms above assigned $components entries.)
            return $components + ['isPublicKey' => true];
        }

        throw new UnexpectedValueException('Key does not have an appropriate number of RSA parameters');
    }

    /**
     * Convert a private key to the appropriate format.
     *
     * @param array<int, BigInteger> $primes
     * @param array<int, BigInteger> $exponents
     * @param array<int, BigInteger> $coefficients
     * @param array<string, mixed> $options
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
        if (isset($password)) {
            throw new InvalidArgumentException('JWK private keys do not support encryption');
        }

        if (count($primes) !== 2) {
            throw new InvalidArgumentException('JWK does not support multi-prime RSA keys');
        }

        $key = [
            'kty' => 'RSA',
            'n' => Strings::base64url_encode($n->toBytes()),
            'e' => Strings::base64url_encode($e->toBytes()),
            'd' => Strings::base64url_encode($d->toBytes()),
            'p' => Strings::base64url_encode($primes[1]->toBytes()),
            'q' => Strings::base64url_encode($primes[2]->toBytes()),
            'dp' => Strings::base64url_encode($exponents[1]->toBytes()),
            'dq' => Strings::base64url_encode($exponents[2]->toBytes()),
            'qi' => Strings::base64url_encode($coefficients[2]->toBytes()),
        ];

        return self::wrapKey($key, $options);
    }

    /**
     * Convert a public key to the appropriate format
     *
     * @param array<string, mixed> $options
     */
    public static function savePublicKey(BigInteger $n, BigInteger $e, array $options = []): string
    {
        $key = [
            'kty' => 'RSA',
            'n' => Strings::base64url_encode($n->toBytes()),
            'e' => Strings::base64url_encode($e->toBytes()),
        ];

        return self::wrapKey($key, $options);
    }
}
