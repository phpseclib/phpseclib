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

use function str_pad;
use function strlen;

/**
 * Prime Finite Fields
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 * @phpstan-consistent-constructor
 */
class Integer extends Base implements \Stringable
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
     * @var BigInteger[]
     */
    protected static array $zero = [];

    /**
     * @var BigInteger[]
     */
    protected static array $one = [];

    /**
     * @var BigInteger[]
     */
    protected static array $two = [];

    /**
     * Constant Time Mask
     *
     * @var array<int, list{BigInteger, BigInteger}>
     */
    protected static array $mask = [];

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
        static::$zero[$instanceID] ??= new BigInteger();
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
        if ($x->instanceID !== $y->instanceID) {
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

        // when p = 3 (mod 4), ie. when p - 1 has only one factor of two, n**((p + 1) / 4) is a square root of n if n has
        // one. that covers most named curves, eg. secp256r1, secp256k1, secp384r1 and secp521r1
        if ($modulo->testBit(1)) {
            $r = $this->value->powMod($modulo->add($one)->bitwise_rightShift(2), $modulo);
            return $reduce($r->multiply($r))->equals($this->value) ? new static($this->instanceID, $r) : null;
        }

        $p_1 = $modulo->subtract($one);
        [$pow] = $p_1->divide($two);
        // only squares have square roots. see https://en.wikipedia.org/wiki/Euler%27s_criterion
        if (!$this->value->powMod($pow, $modulo)->equals($one)) {
            return null;
        }

        $q = clone $p_1;
        $s = BigInteger::scan1divide($q);

        // Tonelli-Shanks does up to about s * s / 2 multiplications, where p - 1 = q * 2**s. that's fine for the
        // primes of the named curves (s is at most 96, for secp224r1) but s can be almost as large as p for a
        // specified curve, so Cipolla's algorithm, whose cost depends on the length of p, is used instead
        if ($s > 32) {
            return $this->cipolla();
        }

        $result = $this->findNonResidue(static fn (BigInteger $z): BigInteger => $z);
        if (!isset($result)) {
            return null;
        }
        [$z] = $result;

        $m = $s;
        $c = $z->powMod($q, $modulo);
        $t = $this->value->powMod($q, $modulo);
        [$temp] = $q->add($one)->divide($two);
        $r = $this->value->powMod($temp, $modulo);

        while (!$t->equals($one)) {
            $i = 0;
            $temp = $t;
            do {
                if (++$i === $m) {
                    return null;
                }
                $temp = $reduce($temp->multiply($temp));
            } while (!$temp->equals($one));

            $b = $c;
            for ($j = $m - $i - 1; $j > 0; $j--) {
                $b = $reduce($b->multiply($b));
            }
            $m = $i;
            $c = $reduce($b->multiply($b));
            $t = $reduce($t->multiply($c));
            $r = $reduce($r->multiply($b));
        }

        return new static($this->instanceID, $r);
    }

    /**
     * Finds a random value for which $f returns a quadratic non-residue
     *
     * Trying 1, 2, 3, etc. would take as many tries as the smallest non-residue is large, which depends on the
     * prime. Half of the values are non-residues, so 64 random ones all being residues means p isn't prime
     *
     * @param callable(BigInteger): BigInteger $f
     * @return array{BigInteger, BigInteger}|null the value and what $f returned for it
     */
    private function findNonResidue(callable $f): ?array
    {
        $one = static::$one[$this->instanceID];
        $modulo = static::$modulo[$this->instanceID];
        $p_1 = $modulo->subtract($one);
        [$pow] = $p_1->divide(static::$two[$this->instanceID]);
        for ($i = 0; $i < 64; $i++) {
            $z = BigInteger::randomRange($one, $p_1);
            $w = $f($z);
            if ($w->powMod($pow, $modulo)->equals($p_1)) {
                return [$z, $w];
            }
        }
        return null;
    }

    /**
     * Finds a square root with Cipolla's algorithm
     *
     * See https://en.wikipedia.org/wiki/Cipolla%27s_algorithm
     *
     * With a such that w = a**2 - n isn't a square, (a + sqrt(w))**((p + 1) / 2) is a square root of n, computed in
     * the field extended with sqrt(w). That takes about two multiplications per bit of p, regardless of how many
     * factors of two p - 1 has
     */
    private function cipolla(): ?self
    {
        $one = static::$one[$this->instanceID];
        $two = static::$two[$this->instanceID];
        $modulo = static::$modulo[$this->instanceID];
        $reduce = static::$reduce[$this->instanceID];
        $n = $this->value;

        $result = $this->findNonResidue(
            static fn (BigInteger $a): BigInteger => $reduce($reduce($a->multiply($a))->add($modulo)->subtract($n))
        );
        if (!isset($result)) {
            return null;
        }
        [$a, $w] = $result;

        // x + y * sqrt(w), starting from a + sqrt(w), raised to (p + 1) / 2 by squaring and multiplying
        [$e] = $modulo->add($one)->divide($two);
        $bits = $e->toBits();
        $x = $a;
        $y = $one;
        for ($i = 1; $i < strlen($bits); $i++) {
            // (x + y * sqrt(w))**2 = x**2 + y**2 * w + 2 * x * y * sqrt(w)
            $xy = $reduce($x->multiply($y));
            $x = $reduce($reduce($x->multiply($x))->add($reduce($reduce($y->multiply($y))->multiply($w))));
            $y = $reduce($xy->add($xy));
            if ($bits[$i] === '1') {
                // (x + y * sqrt(w)) * (a + sqrt(w)) = x * a + y * w + (x + y * a) * sqrt(w)
                $temp = $reduce($reduce($x->multiply($a))->add($reduce($y->multiply($w))));
                $y = $reduce($x->add($reduce($y->multiply($a))));
                $x = $temp;
            }
        }

        // y is 0 when n is a square
        if (!$reduce($x->multiply($x))->equals($n)) {
            return null;
        }
        return new static($this->instanceID, $x);
    }

    public function isOdd(): bool
    {
        return $this->value->isOdd();
    }

    /**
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
        $d = $this->toBigInteger();
        $d_i = [];

        $i = 0;
        while ($d->compare($zero) > 0) {
            if ($d->isOdd()) {
                // start mods

                $bigInteger = $d->testBit($w - 1) ?
                    $d->bitwise_and($mask)->subtract($sub) :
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
     *
     * @return array{value: string}
     */
    public function __debugInfo(): array
    {
        return ['value' => $this->toHex()];
    }
}
