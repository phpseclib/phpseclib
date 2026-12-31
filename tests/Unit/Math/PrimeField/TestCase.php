<?php

namespace phpseclib3\Tests\Unit\Math\PrimeField;

use phpseclib3\Math\BigInteger;
use phpseclib3\Math\PrimeField;
use phpseclib3\Tests\PhpseclibTestCase;

abstract class TestCase extends PhpseclibTestCase
{
    public function testPrimeFieldWithCompositeNumbers()
    {
        $this->expectException('UnexpectedValueException');

        $a = new BigInteger('65', 10);
        $p = new BigInteger('126', 10); // 126 isn't a prime

        $num = new PrimeField($p);
        $num2 = $num->newInteger($a);

        $num2->squareRoot();
    }

    public function testSquareRootWithManyFactorsOfTwoInPMinusOne()
    {
        // p - 1 for secp224r1 is 2**96 * (2**128 - 1)
        $num = new PrimeField(new BigInteger('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001', 16));
        $a = $num->newInteger(new BigInteger('12345678901234567890'));
        $square = $a->multiply($a);

        $root = $square->squareRoot();
        $this->assertNotFalse($root);
        $this->assertTrue($root->multiply($root)->equals($square));

        // 11 isn't a square mod p
        $this->assertFalse($num->newInteger(new BigInteger(11))->squareRoot());
    }

    public function testSquareRootWhenPMinusOneIsAlmostAPowerOfTwo()
    {
        // p - 1 is 1401 * 2**645. Tonelli-Shanks would take about 208000 multiplications for that
        $one = new BigInteger(1);
        $num = new PrimeField((new BigInteger(1401))->bitwise_leftShift(645)->add($one));
        $a = $num->newInteger(new BigInteger('12345678901234567890'));
        $square = $a->multiply($a);

        $root = $square->squareRoot();
        $this->assertNotFalse($root);
        $this->assertTrue($root->multiply($root)->equals($square));

        // 5 isn't a square mod p
        $this->assertFalse($num->newInteger(new BigInteger(5))->squareRoot());
    }

    public function testPrimeFieldWithPrimeNumbers()
    {
        $a = new BigInteger('65', 10);
        $p = new BigInteger('127', 10);

        $num = new PrimeField($p);
        $num2 = $num->newInteger($a);

        $this->assertFalse($num2->squareRoot());
    }

    /**
     * @group github1929
     */
    public function testGarbageCollectedToBytes()
    {
        $blob = base64_decode('BFgsTFQeqKr0toyURbtT43INMDS7FTHjz3yn3MR1/Yv/pb2b9ZCYNQ/Tafe5hQpEJ4TpZOKfikP/hWZvFL8QCPgqbIGqw/KTfA==');
        $public = "\0" . substr($blob, 0, 49);
        $private = substr($blob, -24);

        $point = \phpseclib3\Crypt\EC\Formats\Keys\PKCS1::extractPoint(
            $public,
            new \phpseclib3\Crypt\EC\Curves\secp192r1()
        );

        $this->assertIsString($point[0]->toBytes());
    }

    /**
     * @group github2087
     */
    public function testZero()
    {
        $factory = new PrimeField(new BigInteger('7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED', 16));
        $zero = $factory->newInteger(new BigInteger(0));
        $this->assertSame('0', "$zero");
    }

    public function testSquareRootOfZero()
    {
        $num = new PrimeField(new BigInteger(127));
        $zero = $num->newInteger(new BigInteger(0));

        $root = $zero->squareRoot();
        $this->assertNotFalse($root);
        $this->assertTrue($root->equals($zero));
    }
}
