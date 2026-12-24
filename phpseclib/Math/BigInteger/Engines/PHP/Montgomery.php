<?php

/**
 * PHP Montgomery Modular Exponentiation Engine
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2017-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Math\BigInteger\Engines\PHP;

use phpseclib4\Exception\InvalidArgumentException;
use phpseclib4\Math\BigInteger\Engines\{Engine, PHP};
use phpseclib4\Math\BigInteger\Engines\PHP\Reductions\PowerOfTwo;

use function count;
use function decbin;
use function strlen;
use function strrpos;

/**
 * PHP Montgomery Modular Exponentiation Engine
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class Montgomery extends Base
{
    /**
     * Test for engine validity
     */
    public static function isValidEngine(): bool
    {
        return static::class !== self::class;
    }

    /**
     * Performs modular exponentiation.
     *
     * @template T of PHP
     * @param class-string<T> $class
     * @return T
     */
    protected static function slidingWindow(Engine $x, Engine $e, Engine $n, string $class): PHP
    {
        if (!$x instanceof PHP || !$e instanceof PHP || !$n instanceof PHP) {
            throw new InvalidArgumentException('Montgomery exponentiation only works with PHP engines');
        }
        // is the modulo odd?
        if ($n->value[0] & 1) {
            return parent::slidingWindow($x, $e, $n, $class);
        }
        // if it's not, it's even

        // find the lowest set bit (eg. the max pow of 2 that divides $n)
        for ($i = 0; $i < count($n->value); ++$i) {
            if ($n->value[$i]) {
                $temp = decbin($n->value[$i]);
                $j = strlen($temp) - strrpos($temp, '1') - 1;
                $j += $class::BASE * $i;
                break;
            }
        }
        // at this point, 2^$j * $n/(2^$j) == $n

        $mod1 = clone $n;
        // @phpstan-ignore variable.undefined (powModOuter() rejects a zero modulus, so the loop finds a nonzero limb and sets $j)
        $mod1->rshift($j);
        $mod2 = new $class();
        $mod2->value = [1];
        // @phpstan-ignore variable.undefined (powModOuter() rejects a zero modulus, so the loop finds a nonzero limb and sets $j)
        $mod2->lshift($j);

        $part1 = $mod1->value != [1] ? parent::slidingWindow($x, $e, $mod1, $class) : new $class();
        $part2 = PowerOfTwo::slidingWindow($x, $e, $mod2, $class);

        $y1 = $mod2->modInverse($mod1);
        $y2 = $mod1->modInverse($mod2);

        $result = $part1->multiply($mod2);
        $result = $result->multiply($y1);

        $temp = $part2->multiply($mod1);
        $temp = $temp->multiply($y2);

        $result = $result->add($temp);
        [, $result] = $result->divide($n);

        return $result;
    }
}
