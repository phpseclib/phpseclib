<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Math\PrimeField;

use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Crypt\EC\Curves\secp192r1;
use phpseclib4\Crypt\EC\Formats\Keys\PKCS1;
use phpseclib4\Exception\InvalidArgumentException;
use phpseclib4\Math\BigInteger;
use phpseclib4\Math\PrimeField;
use phpseclib4\Tests\PhpseclibTestCase;

use function base64_decode;
use function substr;

abstract class TestCase extends PhpseclibTestCase
{
    public function testPrimeFieldWithCompositeNumbers(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $a = new BigInteger('65', 10);
        $p = new BigInteger('126', 10); // 126 isn't a prime

        $num = new PrimeField($p);
        $num2 = $num->newInteger($a);

        $num2->squareRoot();
    }

    public function testSquareRootWithManyFactorsOfTwoInPMinusOne(): void
    {
        // p - 1 for secp224r1 is 2**96 * (2**128 - 1)
        $num = new PrimeField(new BigInteger('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001', 16));
        $a = $num->newInteger(new BigInteger('12345678901234567890'));
        $square = $a->multiply($a);

        $root = $square->squareRoot();
        $this->assertNotNull($root);
        $this->assertTrue($root->multiply($root)->equals($square));

        // 11 isn't a square mod p
        $this->assertNull($num->newInteger(new BigInteger(11))->squareRoot());
    }

    public function testSquareRootWhenPMinusOneIsAlmostAPowerOfTwo(): void
    {
        // p - 1 is 1401 * 2**645. Tonelli-Shanks would take about 208000 multiplications for that
        $one = new BigInteger(1);
        $num = new PrimeField((new BigInteger(1401))->bitwise_leftShift(645)->add($one));
        $a = $num->newInteger(new BigInteger('12345678901234567890'));
        $square = $a->multiply($a);

        $root = $square->squareRoot();
        $this->assertNotNull($root);
        $this->assertTrue($root->multiply($root)->equals($square));

        // 5 isn't a square mod p
        $this->assertNull($num->newInteger(new BigInteger(5))->squareRoot());
    }

    public function testPrimeFieldWithPrimeNumbers(): void
    {
        $a = new BigInteger('65', 10);
        $p = new BigInteger('127', 10);

        $num = new PrimeField($p);
        $num2 = $num->newInteger($a);

        $this->assertNull($num2->squareRoot());
    }

    #[Group('github1929')]
    public function testGarbageCollectedToBytes(): void
    {
        $blob = base64_decode('BFgsTFQeqKr0toyURbtT43INMDS7FTHjz3yn3MR1/Yv/pb2b9ZCYNQ/Tafe5hQpEJ4TpZOKfikP/hWZvFL8QCPgqbIGqw/KTfA==');
        $public = "\0" . substr($blob, 0, 49);

        $point = PKCS1::extractPoint(
            $public,
            new secp192r1()
        );

        $this->assertSame(substr($blob, 1, 24), $point[0]->toBytes());
    }

    #[Group('github2087')]
    public function testZero(): void
    {
        $factory = new PrimeField(new BigInteger('7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED', 16));
        $zero = $factory->newInteger(new BigInteger(0));
        $this->assertSame('0', "$zero");
    }

    public function testSquareRootOfZero(): void
    {
        $num = new PrimeField(new BigInteger(127));
        $zero = $num->newInteger(new BigInteger(0));

        $root = $zero->squareRoot();
        $this->assertNotNull($root);
        $this->assertTrue($root->equals($zero));
    }

    /**
     * setReduction()'s closure goes in a static property, so one with a bound $this would
     * keep that object (and the field) alive forever
     */
    public function testSetReductionRequiresStaticClosure(): void
    {
        $field = new PrimeField(new BigInteger(251));
        $field->setReduction(static fn (BigInteger $x): BigInteger => $x->modPow(new BigInteger(1), new BigInteger(251)));
        $this->assertSame('09', $field->newInteger(new BigInteger(260))->toHex());

        $this->expectException(InvalidArgumentException::class);
        // phpcs:ignore SlevomatCodingStandard.Functions.StaticClosure -- setReduction() has to reject it
        $field->setReduction(fn (BigInteger $x): BigInteger => $x);
    }
}
