<?php

/**
 * IEEE P1363 Signature Handler
 *
 * PHP version 8.1+
 *
 * Handles signatures in the format described in
 * https://standards.ieee.org/ieee/1363/2049/ and
 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/sign#ecdsa
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\Formats\Signature;

use phpseclib4\Crypt\EC\BaseCurves\Base as BaseCurve;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Math\BigInteger;

use function ceil;
use function str_pad;
use function strlen;
use function substr;

/**
 * ASN1 Signature Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class IEEE
{
    /**
     * Loads a signature
     *
     * @return array{
     *     r: BigInteger,
     *     s: BigInteger,
     * }
     */
    public static function load(string $sig, ?BaseCurve $curve = null): array
    {
        $len = strlen($sig);
        if ($len & 1) {
            throw new UnexpectedValueException('String length should be an even number');
        }

        // IEEE P1363 / RFC 4754 section 7: r and s are each padded to the length of the curve order, so the
        // signature has exactly one valid length. without this check a signature with its leading zeros stripped
        // (a second encoding of the same signature) would verify
        if (isset($curve) && $len !== 2 * $curve->getLengthInBytes()) {
            throw new UnexpectedValueException('String length should be twice the curve length in bytes');
        }

        $r = new BigInteger(substr($sig, 0, $len >> 1), 256);
        $s = new BigInteger(substr($sig, $len >> 1), 256);

        return ['r' => $r, 's' => $s];
    }

    /**
     * Returns a signature in the appropriate format
     */
    public static function save(BigInteger $r, BigInteger $s, string $curve, int $length): string
    {
        $r = $r->toBytes();
        $s = $s->toBytes();
        $length = (int) ceil($length / 8);
        return str_pad($r, $length, "\0", STR_PAD_LEFT) . str_pad($s, $length, "\0", STR_PAD_LEFT);
    }
}
