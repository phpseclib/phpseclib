<?php

/**
 * OpenSSH Formatted RSA Key Handler
 *
 * PHP version 8.1+
 *
 * Place in $HOME/.ssh/authorized_keys
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\RSA\Formats\Keys;

use SensitiveParameter;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\Formats\Keys\OpenSSH as Progenitor;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Math\BigInteger;

use function base64_encode;
use function strlen;

/**
 * OpenSSH Formatted RSA Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class OpenSSH extends Progenitor
{
    /**
     * Supported Key Types
     *
     * @var list<string>
     */
    protected static array $types = ['ssh-rsa'];

    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     publicExponent: BigInteger,
     *     modulus: BigInteger,
     *     privateExponent: BigInteger,
     *     primes: array{1: BigInteger, 2: BigInteger},
     *     coefficients: array{2: BigInteger},
     *     exponents: array{1: ?BigInteger, 2: ?BigInteger},
     *     comment: string,
     *     isPublicKey: false,
     * }|array{
     *     isPublicKey: true,
     *     modulus: BigInteger,
     *     publicExponent: BigInteger,
     *     comment: ?string,
     * }
     */
    public static function load(
        #[SensitiveParameter] string $key,
        #[SensitiveParameter] ?string $password = null
    ): array {
        static $one;
        $one ??= new BigInteger(1);

        $parsed = parent::load($key, $password);

        if (isset($parsed['paddedKey'])) {
            [$type] = Strings::unpackSSH2('s', $parsed['paddedKey']);
            if ($type != $parsed['type']) {
                throw new UnexpectedValueException("The public and private keys are not of the same type ($type vs $parsed[type])");
            }

            $primes = $coefficients = [];

            [
                $modulus,
                $publicExponent,
                $privateExponent,
                $coefficients[2],
                $primes[1],
                $primes[2],
                $comment,
            ] = Strings::unpackSSH2('i6s', $parsed['paddedKey']);

            $temp = $primes[1]->subtract($one);
            $exponents = [1 => $publicExponent->modInverse($temp)];
            $temp = $primes[2]->subtract($one);
            $exponents[] = $publicExponent->modInverse($temp);

            $isPublicKey = false;

            return [
                'publicExponent' => $publicExponent,
                'modulus' => $modulus,
                'privateExponent' => $privateExponent,
                'primes' => $primes,
                'coefficients' => $coefficients,
                'exponents' => $exponents,
                'comment' => $comment,
                'isPublicKey' => $isPublicKey,
            ];
        }

        // RFC 4253 § 6.6: string "ssh-rsa", mpint e, mpint n
        [$publicExponent, $modulus] = Strings::unpackSSH2('ii', $parsed['publicKey']);
        if (strlen($parsed['publicKey'])) {
            throw new UnexpectedValueException('Unexpected trailing data after the public key (' . strlen($parsed['publicKey']) . ' bytes)');
        }

        return [
            'isPublicKey' => true,
            'modulus' => $modulus,
            'publicExponent' => $publicExponent,
            'comment' => $parsed['comment'],
        ];
    }

    /**
     * Convert a public key to the appropriate format
     *
     * @param array{binary?: bool, comment?: string, ...} $options
     */
    public static function savePublicKey(BigInteger $n, BigInteger $e, array $options = []): string
    {
        $RSAPublicKey = Strings::packSSH2('sii', 'ssh-rsa', $e, $n);

        if ($options['binary'] ?? self::$binary) {
            return $RSAPublicKey;
        }

        $comment = $options['comment'] ?? self::$comment;

        return 'ssh-rsa ' . base64_encode($RSAPublicKey) . ' ' . $comment;
    }

    /**
     * Convert a private key to the appropriate format.
     *
     * @param array<int, BigInteger> $primes
     * @param array<int, BigInteger> $exponents
     * @param array<int, BigInteger> $coefficients
     * @param array{comment?: string, rounds?: int, ...} $options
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
        $publicKey = self::savePublicKey($n, $e, ['binary' => true]);
        $privateKey = Strings::packSSH2('si6', 'ssh-rsa', $n, $e, $d, $coefficients[2], $primes[1], $primes[2]);

        return self::wrapPrivateKey($publicKey, $privateKey, $password, $options);
    }
}
