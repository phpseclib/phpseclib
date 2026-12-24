<?php

/**
 * Curve methods common to all curves
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\BaseCurves;

use Closure;
use SensitiveParameter;
use phpseclib4\Exception\{InvalidStateException, UnexpectedValueException};
use phpseclib4\Math\BigInteger;
use phpseclib4\Math\BinaryField\Integer as BinaryInteger;
use phpseclib4\Math\Common\FiniteField\Integer;
use phpseclib4\Math\PrimeField\Integer as PrimeInteger;

use function strlen;

/**
 * Base
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 *
 * @method array{0: BinaryInteger|PrimeInteger, 1?: BinaryInteger|PrimeInteger} getBasePoint()
 */
abstract class Base
{
    /**
     * The Order
     */
    protected BigInteger $order;

    /**
     * Returns a random integer
     *
     * @return BinaryInteger|PrimeInteger
     */
    public function randomInteger(): Integer
    {
        // @phpstan-ignore property.notFound ($factory belongs to the concrete curve subclass)
        return $this->factory->randomInteger();
    }

    /**
     * Converts a BigInteger to a finite field Integer
     *
     * @return BinaryInteger|PrimeInteger
     */
    public function convertInteger(BigInteger $x): Integer
    {
        // @phpstan-ignore property.notFound ($factory belongs to the concrete curve subclass)
        return $this->factory->newInteger($x);
    }

    /**
     * Returns the length, in bytes, of the modulo
     */
    public function getLengthInBytes(): int
    {
        // @phpstan-ignore property.notFound ($factory belongs to the concrete curve subclass)
        return $this->factory->getLengthInBytes();
    }

    /**
     * Returns the length, in bits, of the modulo
     */
    public function getLength(): int
    {
        // @phpstan-ignore property.notFound ($factory belongs to the concrete curve subclass)
        return $this->factory->getLength();
    }

    /**
     * Multiply a point on the curve by a scalar
     *
     * Uses the montgomery ladder technique as described here:
     *
     * https://en.wikipedia.org/wiki/Elliptic_curve_point_multiplication#Montgomery_ladder
     * https://github.com/phpecc/phpecc/issues/16#issuecomment-59176772
     *
     * @param array{}|array{
     *     0: BinaryInteger|PrimeInteger,
     *     1?: BinaryInteger|PrimeInteger,
     *     2?: BinaryInteger|PrimeInteger,
     *     3?: BinaryInteger|PrimeInteger,
     *     fresh?: true,
     * } $p
     * @return array{}|array{
     *     0: BinaryInteger|PrimeInteger,
     *     1?: BinaryInteger|PrimeInteger,
     *     2?: BinaryInteger|PrimeInteger,
     *     3?: BinaryInteger|PrimeInteger,
     *     fresh?: true,
     * }
     */
    public function multiplyPoint(array $p, #[SensitiveParameter] BigInteger $d): array
    {
        $alreadyInternal = isset($p[2]);
        $r = $alreadyInternal ?
            [[], $p] :
            [[], $this->convertToInternal($p)];

        $d = $d->toBits();
        for ($i = 0; $i < strlen($d); $i++) {
            $d_i = (int) $d[$i];
            // @phpstan-ignore method.notFound (Prime/Binary and named Edwards curves supply addPoint(); Montgomery curves override this scalar-multiplication path.)
            $r[1 - $d_i] = $this->addPoint($r[0], $r[1]);
            // @phpstan-ignore method.notFound (Prime/Binary and named Edwards curves supply doublePoint(); Montgomery curves override this scalar-multiplication path.)
            $r[$d_i] = $this->doublePoint($r[$d_i]);
        }

        return $alreadyInternal ? $r[0] : $this->convertToAffine($r[0]);
    }

    /**
     * Creates a random scalar multiplier
     */
    public function createRandomMultiplier(): BigInteger
    {
        static $one;
        $one ??= new BigInteger(1);

        return BigInteger::randomRange($one, $this->order->subtract($one));
    }

    /**
     * Performs range check
     */
    public function rangeCheck(BigInteger $x): void
    {
        static $zero;
        $zero ??= new BigInteger();

        if (!isset($this->order)) {
            throw new InvalidStateException('setOrder needs to be called before this method');
        }
        // n * G is the point at infinity, like 0 * G
        if ($x->compare($this->order) >= 0 || $x->compare($zero) <= 0) {
            throw new UnexpectedValueException('x must be between 1 and the order of the curve minus 1');
        }
    }

    /**
     * Sets the Order
     */
    public function setOrder(BigInteger $order): void
    {
        $this->order = $order;
    }

    /**
     * Returns the Order
     */
    public function getOrder(): BigInteger
    {
        return $this->order;
    }

    /**
     * Use a custom defined modular reduction function
     *
     * Only curves over prime fields support custom reductions
     */
    public function setReduction(Closure $func): void
    {
        // @phpstan-ignore property.notFound ($factory belongs to the concrete curve subclass)
        $this->factory->setReduction($func);
    }

    /**
     * Returns the affine point
     *
     * @param array{}|array{
     *     0: BinaryInteger|PrimeInteger,
     *     1?: BinaryInteger|PrimeInteger,
     *     2?: BinaryInteger|PrimeInteger,
     *     3?: BinaryInteger|PrimeInteger,
     *     fresh?: true,
     * } $p
     * @return array{}|array{
     *     0: BinaryInteger|PrimeInteger,
     *     1?: BinaryInteger|PrimeInteger,
     *     2?: BinaryInteger|PrimeInteger,
     *     3?: BinaryInteger|PrimeInteger,
     *     fresh?: true,
     * }
     */
    public function convertToAffine(array $p): array
    {
        return $p;
    }

    /**
     * Converts an affine point to a jacobian coordinate
     *
     * @param array{}|array{
     *     0: BinaryInteger|PrimeInteger,
     *     1?: BinaryInteger|PrimeInteger,
     *     2?: BinaryInteger|PrimeInteger,
     *     3?: BinaryInteger|PrimeInteger,
     *     fresh?: true,
     * } $p
     * @return array{}|array{
     *     0: BinaryInteger|PrimeInteger,
     *     1?: BinaryInteger|PrimeInteger,
     *     2?: BinaryInteger|PrimeInteger,
     *     3?: BinaryInteger|PrimeInteger,
     *     fresh?: true,
     * }
     */
    public function convertToInternal(array $p): array
    {
        return $p;
    }

    /**
     * Negates a point
     *
     * @param array{0: BinaryInteger|PrimeInteger, 1: BinaryInteger|PrimeInteger, 2?: BinaryInteger|PrimeInteger, fresh?: true} $p
     * @return array{0: BinaryInteger|PrimeInteger, 1: BinaryInteger|PrimeInteger, 2?: BinaryInteger|PrimeInteger}
     */
    public function negatePoint(array $p): array
    {
        $temp = [
            $p[0],
            $p[1]->negate(),
        ];
        if (isset($p[2])) {
            $temp[] = $p[2];
        }
        return $temp;
    }

    /**
     * Multiply and Add Points
     *
     * @param list<array{}|array{
     *     0: BinaryInteger|PrimeInteger,
     *     1?: BinaryInteger|PrimeInteger,
     *     2?: BinaryInteger|PrimeInteger,
     *     3?: BinaryInteger|PrimeInteger,
     *     fresh?: true,
     * }> $points
     * @param list<BinaryInteger|PrimeInteger> $scalars
     * @return array{}|array{
     *     0: BinaryInteger|PrimeInteger,
     *     1?: BinaryInteger|PrimeInteger,
     *     2?: BinaryInteger|PrimeInteger,
     *     3?: BinaryInteger|PrimeInteger,
     *     fresh?: true,
     * }
     */
    public function multiplyAddPoints(array $points, array $scalars): array
    {
        $p1 = $this->convertToInternal($points[0]);
        $p2 = $this->convertToInternal($points[1]);
        $p1 = $this->multiplyPoint($p1, $scalars[0]->toBigInteger());
        $p2 = $this->multiplyPoint($p2, $scalars[1]->toBigInteger());
        // @phpstan-ignore method.notFound (the curves that use this define addPoint(); Montgomery curves can't and override this to throw an exception)
        $r = $this->addPoint($p1, $p2);
        return $this->convertToAffine($r);
    }
}
