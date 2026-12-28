<?php

/**
 * Raw Signature Handler
 *
 * PHP version 8.1+
 *
 * Handles signatures as arrays
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\Common\Formats\Signature;

use phpseclib4\Math\BigInteger;

/**
 * Raw Signature Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class Raw
{
    /**
     * Loads a signature
     *
     * @param array<string, mixed> $sig
     * @return array{}|array{
     *     r: BigInteger,
     *     s: BigInteger,
     * }
     */
    public static function load(array $sig): array
    {
        return match (true) {
            !isset($sig['r']) || !isset($sig['s']), !$sig['r'] instanceof BigInteger, !$sig['s'] instanceof BigInteger => [],
            default => [
                'r' => $sig['r'],
                's' => $sig['s'],
            ],
        };
    }

    /**
     * Returns a signature in the appropriate format
     *
     * @return array{
     *     r: BigInteger,
     *     s: BigInteger,
     * }
     */
    public static function save(BigInteger $r, BigInteger $s): array
    {
        return ['r' => $r, 's' => $s];
    }
}
