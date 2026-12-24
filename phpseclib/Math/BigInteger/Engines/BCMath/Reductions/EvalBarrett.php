<?php

/**
 * BCMath Dynamic Barrett Modular Exponentiation Engine
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2017-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Math\BigInteger\Engines\BCMath\Reductions;

use Closure;
use phpseclib4\Math\BigInteger\Engines\BCMath;
use phpseclib4\Math\BigInteger\Engines\BCMath\Base;

use function bcdiv;
use function bcmul;
use function bcsub;
use function str_repeat;
use function strlen;

/**
 * PHP Barrett Modular Exponentiation Engine
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class EvalBarrett extends Base
{
    /**
     * Custom Reduction Function
     *
     * @see self::generateCustomReduction
     */
    private static Closure $custom_reduction;

    /**
     * Barrett Modular Reduction
     *
     * This calls a dynamically generated loop unrolled function that's specific to a given modulo.
     * Array lookups are avoided as are if statements testing for how many bits the host OS supports, etc.
     */
    protected static function reduce(string $n, string $m): string
    {
        $inline = self::$custom_reduction;
        return $inline($n);
    }

    /**
     * Generate Custom Reduction
     */
    protected static function generateCustomReduction(BCMath $m, string $class): Closure
    {
        $m = $m->value;
        $m_length = strlen($m);

        if ($m_length < 5) {
            $code = 'return bcmod($n, \'' . $m . '\', 0);';
            eval('$func = function ($n) { ' . $code . '};');
            // @phpstan-ignore variable.undefined (The eval's only statement assigns $func; a parse error throws before this line.)
            self::$custom_reduction = $func;
            // @phpstan-ignore variable.undefined (The eval's only statement assigns $func; a parse error throws before this line.)
            return $func;
        }

        $lhs = '1' . str_repeat('0', $m_length + ($m_length >> 1));
        $u = bcdiv($lhs, $m, 0);
        $m1 = bcsub($lhs, bcmul($u, $m, 0), 0);

        $cutoff = $m_length + ($m_length >> 1);

        $m = "'$m'";
        $u = "'$u'";
        $m1 = "'$m1'";

        $code = '
            if (strlen($n) > ' . (2 * $m_length) . ') {
                return bcmod($n, ' . $m . ', 0);
            }

            $lsd = substr($n, -' . $cutoff . ');
            $msd = substr($n, 0, -' . $cutoff . ');

            $temp = bcmul($msd, ' . $m1 . ', 0);
            $n = bcadd($lsd, $temp, 0);

            $temp = substr($n, 0, ' . (-$m_length + 1) . ');
            $temp = bcmul($temp, ' . $u . ', 0);
            $temp = substr($temp, 0, ' . (-($m_length >> 1) - 1) . ');
            $temp = bcmul($temp, ' . $m . ', 0);

            $result = bcsub($n, $temp, 0);

            if ($result[0] == \'-\') {
                $temp = \'1' . str_repeat('0', $m_length + 1) . '\';
                $result = bcadd($result, $temp, 0);
            }

            while (bccomp($result, ' . $m . ') >= 0) {
                $result = bcsub($result, ' . $m . ', 0);
            }

            return $result;';

        eval('$func = function ($n) { ' . $code . '};');

        // @phpstan-ignore variable.undefined (The eval's only statement assigns $func; a parse error throws before this line.)
        self::$custom_reduction = $func;

        // @phpstan-ignore variable.undefined (The eval's only statement assigns $func; a parse error throws before this line.)
        return $func;
    }
}
