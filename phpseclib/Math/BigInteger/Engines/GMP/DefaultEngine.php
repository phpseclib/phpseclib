<?php

/**
 * GMP Modular Exponentiation Engine
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2017-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Math\BigInteger\Engines\GMP;

use phpseclib4\Math\BigInteger\Engines\GMP;

use function function_exists;
use function gmp_powm;
use function gmp_powm_sec; // @phpstan-ignore function.notFound (gmp_powm_sec() is new in PHP 8.6 and PHPStan doesn't know about it yet)
use function gmp_sign;
use function gmp_testbit;

/**
 * GMP Modular Exponentiation Engine
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class DefaultEngine extends GMP
{
    /**
     * Performs modular exponentiation.
     */
    protected static function powModHelper(GMP $x, GMP $e, GMP $n): GMP
    {
        $temp = new GMP();
        // how long gmp_powm_sec() takes doesn't depend on the bits of the exponent, which can be a private key, but
        // it needs an odd modulus and an exponent that's greater than zero per
        // https://gmplib.org/manual/Integer-Exponentiation.html
        // https://www.php.net/manual/en/migration86.new-features.php#migration86.new-features.gmp mentions additional requirements:
        // "Requires GNU MP 5.0.0 or later; it is not available on official Windows builds using MPIR."
        $temp->value = function_exists('gmp_powm_sec') && gmp_sign($e->value) > 0 && gmp_testbit($n->value, 0) ?
            gmp_powm_sec($x->value, $e->value, $n->value) :
            gmp_powm($x->value, $e->value, $n->value);

        return $x->normalize($temp);
    }
}
