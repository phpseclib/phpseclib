<?php

declare(strict_types=1);

/**
 * Prime Finite Fields
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib4\Math\PrimeField;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Exception\{InvalidArgumentException, UnexpectedValueException};
use phpseclib4\Math\{BigInteger, PrimeField};
use phpseclib4\Math\Common\FiniteField\Integer as Base;

/**
 * Prime Finite Fields
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 * @phpstan-consistent-constructor
 */
class Integer extends Base
{
    /**
     * Holds the PrimeField's value
     */
    protected BigInteger $value;

    /**
     * Keeps track of current instance
     */
    protected int $instanceID;

    /**
     * Weak references to the live PrimeFields, by instance ID
     *
     * Integer's constructor gets its PrimeField from here. They're weak so that this array doesn't keep
     * the PrimeFields alive; the Integers' own (strong) references in $field do that.
     *
     * @var array<int, \WeakReference<PrimeField>>
     */
    protected static array $fields = [];

    /**
     * The PrimeField this Integer belongs to
     *
     * Held so that the PrimeField (and, with it, the static per-instance caches that its destructor
     * clears) lives at least as long as any of its elements.
     */
    protected readonly PrimeField $field;

    /**
     * Holds the PrimeField's modulo
     *
     * @var array<int, BigInteger>
     */
    protected static array $modulo = [];

    /**
     * Holds a pre-generated function to perform modulo reductions
     *
     * @var array<int, callable(BigInteger):BigInteger>
     */
    protected static array $reduce = [];

    /**
     * Zero
     *
     * @var BigInteger[]
     */
    protected static array $zero = [];

    /**
     * One
     *
     * @var BigInteger[]
     */
    protected static array $one = [];

    /**
     * Two
     *
     * @var BigInteger[]
     */
    protected static array $two = [];

    /**
     * Constant Time Mask
     *
     * @var array<int, list{BigInteger, BigInteger}>
     */
    protected static array $mask = [];

    /**
     * Default constructor
     */
    public function __construct(int $instanceID, ?BigInteger $num = null)
    {
        $this->instanceID = $instanceID;
        $field = (static::$fields[$instanceID] ?? null)?->get();
        if (!isset($field)) {
            throw new InvalidArgumentException("There's no PrimeField with an instance ID of $instanceID");
        }
        $this->field = $field;
        if (!isset($num)) {
            $this->value = clone static::$zero[$instanceID];
        } else {
            $reduce = static::$reduce[$instanceID];
            $this->value = $reduce($num);
        }
    }

    /**
     * Register the PrimeField for a given instance
     */
    public static function setField(int $instanceID, PrimeField $field): void
    {
        static::$fields[$instanceID] = \WeakReference::create($field);
    }

    /**
     * Set the modulo for a given instance
     */
    public static function setModulo(int $instanceID, BigInteger $modulo): void
    {
        static::$modulo[$instanceID] = $modulo;
        $one = new BigInteger(1);
        static::$mask[$instanceID] = [
            new BigInteger(0),
            $one->bitwise_leftShift($modulo->getLength())->subtract($one)
        ];
    }

    /**
     * Set the modulo for a given instance
     */
    public static function setRecurringModuloFunction(int $instanceID, callable $function): void
    {
        static::$reduce[$instanceID] = $function;
        if (!isset(static::$zero[$instanceID])) {
            static::$zero[$instanceID] = new BigInteger();
        }
    }

    /**
     * Delete the modulo for a given instance
     */
    public static function cleanupCache(int $instanceID): void
    {
        unset(
            static::$fields[$instanceID],
            static::$modulo[$instanceID],
            static::$reduce[$instanceID],
            static::$zero[$instanceID],
            static::$one[$instanceID],
            static::$two[$instanceID],
            static::$mask[$instanceID]
        );
    }

    /**
     * Returns the modulo
     */
    public static function getModulo(int $instanceID): BigInteger
    {
        return static::$modulo[$instanceID];
    }

    /**
     * Tests a parameter to see if it's of the right instance
     *
     * Throws an exception if the incorrect class is being utilized
     */
    public static function checkInstance(self $x, self $y): void
    {
        if ($x->instanceID != $y->instanceID) {
            throw new UnexpectedValueException('The instances of the two PrimeField\Integer objects do not match');
        }
    }

    /**
     * Tests the equality of two numbers.
     */
    public function equals(self $x): bool
    {
        static::checkInstance($this, $x);

        return $this->value->equals($x->value);
    }

    /**
     * Compares two numbers.
     */
    public function compare(self $x): int
    {
        static::checkInstance($this, $x);

        return $this->value->compare($x->value);
    }

    /**
     * Conditionally add the modulus, without branching on the value.
     *
     * $diff must be in (-modulo, modulo). Returns $diff + modulo when $diff is
     * negative, $diff otherwise.
     */
    private function conditionalAddModulo(BigInteger $diff): self
    {
        $mask = static::$mask[$this->instanceID][(int) $diff->isNegative()];

        $temp = new static($this->instanceID);
        $temp->value = $diff->add(
            static::$modulo[$this->instanceID]->bitwise_and($mask)
        );
        return $temp;
    }

    /**
     * Adds two PrimeFieldIntegers.
     */
    public function add(self $x): self
    {
        static::checkInstance($this, $x);

        // $this->value + $x->value is in [0, 2m), so subtracting once lands in [-m, m)
        return $this->conditionalAddModulo(
            $this->value->add($x->value)->subtract(static::$modulo[$this->instanceID])
        );
    }

    /**
     * Subtracts two PrimeFieldIntegers.
     */
    public function subtract(self $x): self
    {
        static::checkInstance($this, $x);

        // already in (-m, m)
        return $this->conditionalAddModulo($this->value->subtract($x->value));
    }

    /**
     * Multiplies two PrimeFieldIntegers.
     */
    public function multiply(self $x): self
    {
        static::checkInstance($this, $x);

        return new static($this->instanceID, $this->value->multiply($x->value));
    }

    /**
     * Divides two PrimeFieldIntegers.
     */
    public function divide(self $x): self
    {
        static::checkInstance($this, $x);

        $denominator = $x->value->modInverse(static::$modulo[$this->instanceID]);
        return new static($this->instanceID, $this->value->multiply($denominator));
    }

    /**
     * Performs power operation on a PrimeFieldInteger.
     */
    public function pow(BigInteger $x): self
    {
        $temp = new static($this->instanceID);
        $temp->value = $this->value->powMod($x, static::$modulo[$this->instanceID]);

        return $temp;
    }

    /**
     * Calculates the square root
     *
     * @link https://en.wikipedia.org/wiki/Tonelli%E2%80%93Shanks_algorithm
     */
    public function squareRoot(): ?self
    {
        // Tonelli-Shanks only finds the roots of nonzero squares
        if ($this->value->equals(static::$zero[$this->instanceID])) {
            return clone $this;
        }

        if (!isset(static::$one[$this->instanceID])) {
            static::$one[$this->instanceID] = new BigInteger(1);
            static::$two[$this->instanceID] = new BigInteger(2);
        }
        $one = &static::$one[$this->instanceID];
        $two = &static::$two[$this->instanceID];
        $modulo = &static::$modulo[$this->instanceID];
        $reduce = &static::$reduce[$this->instanceID];

        $p_1 = $modulo->subtract($one);
        $q = clone $p_1;
        $s = BigInteger::scan1divide($q);
        [$pow] = $p_1->divide($two);
        for ($z = $one; !$z->equals($modulo); $z = $z->add($one)) {
            $temp = $z->powMod($pow, $modulo);
            if ($temp->equals($p_1)) {
                break;
            }
        }

        $m = new BigInteger($s);
        $c = $z->powMod($q, $modulo);
        $t = $this->value->powMod($q, $modulo);
        [$temp] = $q->add($one)->divide($two);
        $r = $this->value->powMod($temp, $modulo);

        while (!$t->equals($one)) {
            for ($i = clone $one; $i->compare($m) < 0; $i = $i->add($one)) {
                if ($t->powMod($two->pow($i), $modulo)->equals($one)) {
                    break;
                }
            }

            if ($i->compare($m) == 0) {
                return null;
            }
            $b = $c->powMod($two->pow($m->subtract($i)->subtract($one)), $modulo);
            $m = $i;
            $c = $reduce($b->multiply($b));
            $t = $reduce($t->multiply($c));
            $r = $reduce($r->multiply($b));
        }

        return new static($this->instanceID, $r);
    }

    /**
     * Is Odd?
     */
    public function isOdd(): bool
    {
        return $this->value->isOdd();
    }

    /**
     * Negate
     *
     * A negative number can be written as 0-12. With modulos, 0 is the same thing as the modulo
     * so 0-12 is the same thing as modulo-12
     */
    public function negate(): self
    {
        return new static($this->instanceID, static::$modulo[$this->instanceID]->subtract($this->value));
    }

    /**
     * Converts an Integer to a byte string (eg. base-256).
     */
    public function toBytes(): string
    {
        $length = static::$modulo[$this->instanceID]->getLengthInBytes();
        return str_pad($this->value->toBytes(), $length, "\0", STR_PAD_LEFT);
    }

    /**
     * Converts an Integer to a hex string (eg. base-16).
     */
    public function toHex(): string
    {
        return Strings::bin2hex($this->toBytes());
    }

    /**
     * Converts an Integer to a bit string (eg. base-2).
     */
    public function toBits(): string
    {
        $length = static::$modulo[$this->instanceID]->getLength();

        return str_pad($this->value->toBits(), $length, '0', STR_PAD_LEFT);
    }

    /**
     * Returns the w-ary non-adjacent form (wNAF)
     *
     * @param int $w optional
     * @return array<int, int>
     */
    public function getNAF(int $w = 1): array
    {
        $w++;

        $zero = &static::$zero[$this->instanceID];

        $mask = new BigInteger((1 << $w) - 1);
        $sub = new BigInteger(1 << $w);
        //$sub = new BigInteger(1 << ($w - 1));
        $d = $this->toBigInteger();
        $d_i = [];

        $i = 0;
        while ($d->compare($zero) > 0) {
            if ($d->isOdd()) {
                // start mods

                $bigInteger = $d->testBit($w - 1) ?
                    $d->bitwise_and($mask)->subtract($sub) :
                    //$sub->subtract($d->bitwise_and($mask)) :
                    $d->bitwise_and($mask);
                // end mods
                $d = $d->subtract($bigInteger);
                $d_i[$i] = (int) $bigInteger->toString();
            } else {
                $d_i[$i] = 0;
            }
            $shift = !$d->equals($zero) && $d->bitwise_and($mask)->equals($zero) ? $w : 1; // $w or $w + 1?
            $d = $d->bitwise_rightShift($shift);
            while (--$shift > 0) {
                $d_i[++$i] = 0;
            }
            $i++;
        }

        return $d_i;
    }

    /**
     * Converts an Integer to a BigInteger
     */
    public function toBigInteger(): BigInteger
    {
        return clone $this->value;
    }

    /**
     *  __toString() magic method
     */
    public function __toString(): string
    {
        return (string) $this->value;
    }

    /**
     *  __debugInfo() magic method
     */
    public function __debugInfo(): array
    {
        return ['value' => $this->toHex()];
    }
}
