<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2012-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Math\BigInteger;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Exception\BadConfigurationException;
use phpseclib4\Exception\DivisionByZeroException;
use phpseclib4\Exception\InvalidArgumentException;
use phpseclib4\Math\BigInteger;
use phpseclib4\Math\BigInteger\Engines\BCMath;
use phpseclib4\Math\BigInteger\Engines\GMP;
use phpseclib4\Math\BigInteger\Engines\PHP32;
use phpseclib4\Math\BigInteger\Engines\PHP64;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_map;
use function chr;
use function hash;
use function in_array;
use function method_exists;
use function print_r;
use function range;
use function serialize;
use function str_repeat;
use function strlen;
use function strtoupper;
use function strval;
use function substr;
use function unserialize;

abstract class TestCase extends PhpseclibTestCase
{
    abstract public function getInstance(int|string $x = 0, int $base = 10): BigInteger|GMP|BCMath|PHP32|PHP64;

    /**
     * @return class-string<BigInteger|GMP|BCMath|PHP32|PHP64>
     */
    abstract public static function getStaticClass(): string;

    public static function tearDownAfterClass(): void
    {
        // setUpBeforeClass() changes the modexp engine for the whole process, which can make later tests very slow
        [$main, $modexp] = BigInteger::getEngine();
        BigInteger::setEngine($main, [$modexp]);
    }

    public function testConstructorBase2(): void
    {
        // 2**65 = 36893488147419103232
        $this->assertSame('36893488147419103232', (string) $this->getInstance('1' . str_repeat('0', 65), 2));
    }

    public function testConstructorBase10(): void
    {
        $this->assertSame('18446744073709551616', (string) $this->getInstance('18446744073709551616'));
    }

    public function testConstructorBase16(): void
    {
        $this->assertSame('50', (string) $this->getInstance('0x32', 16));
        $this->assertSame('12345678910', (string) $this->getInstance('0x2DFDC1C3E', 16));
        $this->assertSame('18446744073709551615', (string) $this->getInstance('0xFFFFFFFFFFFFFFFF', 16));
        $this->assertSame('18446744073709551616', (string) $this->getInstance('0x10000000000000000', 16));
    }

    public function testConstructorInteger(): void
    {
        $this->assertSame('0', (string) $this->getInstance());
        $this->assertSame('-5', (string) $this->getInstance(-5));
        $this->assertSame((string) PHP_INT_MAX, (string) $this->getInstance(PHP_INT_MAX));
        $this->assertSame((string) PHP_INT_MIN, (string) $this->getInstance(PHP_INT_MIN));

        // the base only applies to strings
        foreach ([2, 16, 256, -256] as $base) {
            $this->assertSame('0', (string) $this->getInstance(0, $base));
            $this->assertSame('110', (string) $this->getInstance(110, $base));
            $this->assertSame('-110', (string) $this->getInstance(-110, $base));
        }
    }

    public function testConstructorBase256(): void
    {
        $this->assertSame('-128', (string) $this->getInstance("\x80", -256));
    }

    public function testToBytes(): void
    {
        $this->assertSame(chr(65), $this->getInstance('65')->toBytes());
    }

    public function testToBytesTwosCompliment(): void
    {
        $this->assertSame(chr(126), $this->getInstance('01111110', 2)->toBytes(true));
    }

    public function testToHex(): void
    {
        $this->assertSame('41', $this->getInstance('65')->toHex());
    }

    public function testToBits(): void
    {
        $this->assertSame('1000001', $this->getInstance('65')->toBits());
        $this->assertSame('10', $this->getInstance('-2')->toBits());
        $this->assertSame('11111110', $this->getInstance('-2')->toBits(true));
    }

    public function testAdd(): void
    {
        $x = $this->getInstance('18446744073709551615');
        $y = $this->getInstance('100000000000');

        $a = $x->add($y);
        $b = $y->add($x);

        $this->assertTrue($a->equals($b));
        $this->assertTrue($b->equals($a));

        $this->assertSame('18446744173709551615', (string) $a);
        $this->assertSame('18446744173709551615', (string) $b);
    }

    public function testSubtract(): void
    {
        $x = $this->getInstance('18446744073709551618');
        $y = $this->getInstance('4000000000000');
        $this->assertSame('18446740073709551618', (string) $x->subtract($y));
    }

    public function testMultiply(): void
    {
        $x = $this->getInstance('8589934592');                // 2**33
        $y = $this->getInstance('36893488147419103232');    // 2**65

        $a = $x->multiply($y); // 2**98
        $b = $y->multiply($x); // 2**98

        $this->assertTrue($a->equals($b));
        $this->assertTrue($b->equals($a));

        $this->assertSame('316912650057057350374175801344', (string) $a);
        $this->assertSame('316912650057057350374175801344', (string) $b);
    }

    public function testDivide(): void
    {
        $x = $this->getInstance('1180591620717411303425');    // 2**70 + 1
        $y = $this->getInstance('12345678910');

        [$q, $r] = $x->divide($y);

        $this->assertSame('95627922070', (string) $q);
        $this->assertSame('10688759725', (string) $r);

        $x = $this->getInstance('3369993333393829974333376885877453834204643052817571560137951281152');
        $y = $this->getInstance('4294967296');

        [$q, $r] = $x->divide($y);

        $this->assertSame('784637716923335095479473677900958302012794430558004314112', (string) $q);
        $this->assertSame('0', (string) $r);

        $x = $this->getInstance('3369993333393829974333376885877453834204643052817571560137951281153');
        $y = $this->getInstance('4294967296');

        [$q, $r] = $x->divide($y);

        $this->assertSame('784637716923335095479473677900958302012794430558004314112', (string) $q);
        $this->assertSame('1', (string) $r);
    }

    public function testDivideWithZeroLimbsInTheQuotient(): void
    {
        $one = $this->getInstance(1);
        $y = $this->getInstance('123456789abcdef0123456789abcdef', 16);
        foreach ([26, 31] as $limb) { // the two limb sizes, in bits
            $high = $one->bitwise_leftShift(3 * $limb);
            foreach ([$high->add($one), $high->add($one->bitwise_leftShift($limb))->add($one)] as $quotient) {
                foreach ([$this->getInstance(), $y->subtract($one)] as $remainder) {
                    [$q, $r] = $quotient->multiply($y)->add($remainder)->divide($y);

                    // equals() also notices a quotient whose limbs are too big, which toString() hides
                    $this->assertTrue($q->equals($quotient), "$quotient * $y + $remainder: quotient $q");
                    $this->assertTrue($r->equals($remainder), "$quotient * $y + $remainder: remainder $r");
                }
            }
        }
    }

    public function testShiftAndSplitQuotient(): void
    {
        $x = $this->getInstance('123456789012345678901234567890123456789012345678901234567890');
        [$q] = $x->divide($this->getInstance(7));

        $this->assertSame(
            '22357153241964268047649965636440496229929763908707262105156418139076687799640659612139520',
            (string) $q->bitwise_leftShift(100)
        );
        $this->assertSame('16040470786375236704411634736986922402270120811', (string) $q->bitwise_rightShift(40));
        $this->assertSame(
            ['12653700304711164', '359351145846803537876', '1087172164640547415582'],
            array_map(strval(...), $q->bitwise_split(70))
        );
    }

    public function testDivideNegativeExact(): void
    {
        // The second element of divide() is the "common residue" -- the first
        // positive modulo -- so only a negative remainder gets the divisor added.
        // When the division is exact the remainder is already 0, and adding the
        // divisor returned the modulus itself, which is never a valid residue.
        // The GMP and BCMath engines returned 0 here; the PHP engines did not.
        foreach ([['-256', '256'], ['-7', '7'], ['-256', '2'], ['-7', '1']] as [$a, $b]) {
            [, $r] = $this->getInstance($a)->divide($this->getInstance($b));
            $this->assertSame('0', (string) $r, "$a / $b should leave no remainder");
            $this->assertNotSame($b, (string) $r, "$a / $b returned the divisor as the residue");
        }

        // Same again with a divisor too large for the single-digit branch of
        // divideHelper(), so the general long-division path is covered too.
        [$q, $r] = $this->getInstance('-340282366920938463463374607431768211456')
            ->divide($this->getInstance('18446744073709551616'));
        $this->assertSame('-18446744073709551616', (string) $q);
        $this->assertSame('0', (string) $r);
    }

    public function testModPowModuloOne(): void
    {
        foreach (['-7', '0', '7'] as $base) {
            foreach (['0', '1', '17'] as $exponent) {
                foreach (['1', '-1'] as $modulus) {
                    $a = $this->getInstance($base);
                    $e = $this->getInstance($exponent);
                    $n = $this->getInstance($modulus);
                    $this->assertSame('0', (string) $a->modPow($e, $n));
                }
            }
        }
    }

    public function testModPow(): void
    {
        $a = $this->getInstance('10');
        $b = $this->getInstance('20');
        $c = $this->getInstance('30');
        $d = $a->modPow($b, $c);

        $this->assertSame('10', (string) $d);
    }

    public function testModPowWithOddAndEvenModuli(): void
    {
        $tests = [
            // base, exponent, modulus, expected
            ['3', '0', '7', '1'],
            ['0', '5', '7', '0'],
            ['5', '117', '1000', '125'],
            ['5', '117', '1001', '993'],
            ['12', '3', '7', '6'],
            ['-3', '3', '7', '1'],
            ['3', '3', '-7', '6'],
            ['65537', '16045690984503098046', '170141183460469231731687303715884105727', '68643028301142573241986646901109965498'],
        ];
        foreach ($tests as [$base, $exponent, $modulus, $expected]) {
            $result = $this->getInstance($base)->modPow($this->getInstance($exponent), $this->getInstance($modulus));
            $this->assertSame($expected, (string) $result, "$base ^ $exponent mod $modulus");
        }
    }

    public function testModInverse(): void
    {
        $a = $this->getInstance(30);
        $b = $this->getInstance(17);

        $c = $a->modInverse($b);
        $this->assertSame('4', (string) $c);

        $d = $a->multiply($c);
        [, $r] = $d->divide($b);
        $this->assertSame('1', (string) $r);

        $a = $this->getInstance(500);
        $b = $this->getInstance(100);
        $result = $a->modInverse($b);
        $this->assertNull($result);
    }

    public function testModInverseNegativeNonCoprime(): void
    {
        $cases = [
            ['-6', '15'],
            ['-500', '100'],
            ['-340282366920938463463374607431768211456', '18446744073709551616'],
        ];
        foreach ($cases as [$a, $n]) {
            $this->assertNull($this->getInstance($a)->modInverse($this->getInstance($n)));
        }
    }

    public function testModInverseNegativeCoprime(): void
    {
        $this->assertSame('13', (string) $this->getInstance(-30)->modInverse($this->getInstance(17)));
    }

    public function testExtendedGCD(): void
    {
        $a = $this->getInstance(693);
        $b = $this->getInstance(609);

        $arr = $a->extendedGCD($b);

        $this->assertSame('21', (string) $arr['gcd']);
        $this->assertSame('21', (string) $a->multiply($arr['x'])->add($b->multiply($arr['y'])));
    }

    public function testGCD(): void
    {
        $x = $this->getInstance(693);
        $y = $this->getInstance(609);
        $this->assertSame('21', (string) $x->gcd($y));
    }

    public function testGCDOfNegativeNumbers(): void
    {
        foreach ([[12, -18], [-12, 18], [-12, -18]] as [$x, $y]) {
            $x = $this->getInstance($x);
            $y = $this->getInstance($y);

            $this->assertSame('6', (string) $x->gcd($y));

            $arr = $x->extendedGCD($y);
            $this->assertSame('6', (string) $arr['gcd']);
            $this->assertSame('6', (string) $x->multiply($arr['x'])->add($y->multiply($arr['y'])));
        }
    }

    public function testAbs(): void
    {
        $x = $this->getInstance('-18446744073709551617');
        $y = $x->abs();

        $this->assertSame('-18446744073709551617', (string) $x);
        $this->assertSame('18446744073709551617', (string) $y);
    }

    public function testEquals(): void
    {
        $x = $this->getInstance('18446744073709551616');
        $y = $this->getInstance('18446744073709551616');

        $this->assertTrue($x->equals($y));
        $this->assertTrue($y->equals($x));
    }

    public function testCompare(): void
    {
        $a = $this->getInstance('-18446744073709551616');
        $b = $this->getInstance('36893488147419103232');
        $c = $this->getInstance('36893488147419103232');
        $d = $this->getInstance('316912650057057350374175801344');

        // a < b
        $this->assertLessThan(0, $a->compare($b));
        $this->assertGreaterThan(0, $b->compare($a));

        // b = c
        $this->assertSame(0, $b->compare($c));
        $this->assertSame(0, $c->compare($b));

        // c < d
        $this->assertLessThan(0, $c->compare($d));
        $this->assertGreaterThan(0, $d->compare($c));

        $this->assertSame(-1, $this->getInstance(-999)->compare($this->getInstance(370)));
        $this->assertSame(1, $this->getInstance(999)->compare($this->getInstance(-700)));
    }

    public function testBitwiseAND(): void
    {
        $x = $this->getInstance('66666666666666666666666', 16);
        $y = $this->getInstance('33333333333333333333333', 16);
        $z = $this->getInstance('22222222222222222222222', 16);

        $this->assertSame($z->toHex(), $x->bitwise_AND($y)->toHex());
    }

    public function testBitwiseOR(): void
    {
        $x = $this->getInstance('11111111111111111111111', 16);
        $y = $this->getInstance('EEEEEEEEEEEEEEEEEEEEEEE', 16);
        $z = $this->getInstance('FFFFFFFFFFFFFFFFFFFFFFF', 16);

        $this->assertSame($z->toHex(), $x->bitwise_OR($y)->toHex());

        $x = $this->getInstance('AFAFAFAFAFAFAFAFAFAFAFAF', 16);
        $y = $this->getInstance('133713371337133713371337', 16);
        $z = $this->getInstance('BFBFBFBFBFBFBFBFBFBFBFBF', 16);

        $this->assertSame($z->toHex(), $x->bitwise_OR($y)->toHex());

        $x = -0xFFFF;
        $y = 2;
        $z = $x ^ $y;

        $x = $this->getInstance($x);
        $y = $this->getInstance($y);
        $z = $this->getInstance($z);

        $this->assertSame($z->toString(), $x->bitwise_OR($y)->toString());
        $this->assertSame($z->toString(), $y->bitwise_OR($x)->toString());
    }

    public function testBitwiseXOR(): void
    {
        $x = $this->getInstance('AFAFAFAFAFAFAFAFAFAFAFAF', 16);
        $y = $this->getInstance('133713371337133713371337', 16);
        $z = $this->getInstance('BC98BC98BC98BC98BC98BC98', 16);

        $this->assertSame($z->toHex(), $x->bitwise_XOR($y)->toHex());

        // @group github1245

        $a = $this->getInstance(1);
        $b = $this->getInstance(-2);
        $c = $a->bitwise_xor($b);
        $this->assertSame('-1', "$c");

        $a = $this->getInstance('-6725760161961546982');
        $b = $this->getInstance(51);
        $c = $a->bitwise_xor($b);
        $this->assertSame('-6725760161961546967', "$c");
    }

    public function testBitwiseOperationsOnNegativeNumbers(): void
    {
        // the numbers take one to four bytes in two's compliment, so most pairs differ in length
        $numbers = [0, 1, -1, 127, -128, 128, -129, 255, -255, 61453, -65536, 0x7FFFFFFF, -0x7FFFFFFF];

        foreach ($numbers as $a) {
            foreach ($numbers as $b) {
                $x = $this->getInstance($a);
                $y = $this->getInstance($b);

                $this->assertSame((string) ($a & $b), (string) $x->bitwise_and($y), "$a & $b");
                $this->assertSame((string) ($a | $b), (string) $x->bitwise_or($y), "$a | $b");
                $this->assertSame((string) ($a ^ $b), (string) $x->bitwise_xor($y), "$a ^ $b");
            }
        }

        $x = $this->getInstance('123456789012345678901234567890');
        $y = $this->getInstance(-256);

        $this->assertSame('123456789012345678901234567680', (string) $x->bitwise_and($y));
        $this->assertSame('-46', (string) $x->bitwise_or($y));
        $this->assertSame('-123456789012345678901234567726', (string) $x->bitwise_xor($y));
    }

    public function testTestBit(): void
    {
        foreach ([0, 1, -1, 5, -5, 127, -128, 255, -256, 61453, -65536, 0x7FFFFFFF, -0x7FFFFFFF] as $number) {
            $x = $this->getInstance($number);
            for ($i = 0; $i < 31; $i++) {
                $this->assertSame((bool) ($number >> $i & 1), $x->testBit($i), "bit $i of $number");
            }
            $this->assertSame($number < 0, $x->testBit(200), "bit 200 of $number");
        }

        // -(2 ** 100) has 100 zeros, followed by ones
        $x = $this->getInstance('-1267650600228229401496703205376');
        $this->assertFalse($x->testBit(0));
        $this->assertFalse($x->testBit(99));
        $this->assertTrue($x->testBit(100));
        $this->assertTrue($x->testBit(101));
    }

    public function testBitwiseNOT(): void
    {
        $x = $this->getInstance('EEEEEEEEEEEEEEEEEEEEEEE', 16);
        $z = $this->getInstance('11111111111111111111111', 16);

        $this->assertSame($z->toHex(), $x->bitwise_NOT()->toHex());

        $a = $this->getInstance(0);
        $a->bitwise_not();

        $this->assertSame('0', $a->toString());
    }

    public function testIsOdd(): void
    {
        $this->assertFalse($this->getInstance(0)->isOdd());
        $this->assertTrue($this->getInstance(1)->isOdd());
        $this->assertFalse($this->getInstance(2)->isOdd());
        $this->assertTrue($this->getInstance(-3)->isOdd());
        $this->assertTrue($this->getInstance('10000000000000000000000000000001', 16)->isOdd());
        $this->assertFalse($this->getInstance('10000000000000000000000000000000', 16)->isOdd());
    }

    public function testBitwiseLeftShift(): void
    {
        $x = $this->getInstance('0x0000000FF0000000', 16);
        $y = $this->getInstance('0x000FF00000000000', 16);

        $this->assertSame($y->toHex(), $x->bitwise_LeftShift(16)->toHex());
    }

    public function testBitwiseRightShift(): void
    {
        $x = $this->getInstance('0x0000000FF0000000', 16);
        $y = $this->getInstance('0x00000000000FF000', 16);
        $z = $this->getInstance('0x000000000000000F', 16);
        $n = $this->getInstance(0);

        $this->assertSame($y->toHex(), $x->bitwise_RightShift(16)->toHex());
        $this->assertSame($z->toHex(), $x->bitwise_RightShift(32)->toHex());
        $this->assertSame($n->toHex(), $x->bitwise_RightShift(36)->toHex());
    }

    public function testBitwiseShiftOfANegativeNumber(): void
    {
        $x = $this->getInstance('-49');

        $this->assertSame('-784', (string) $x->bitwise_leftShift(4));
        $this->assertSame('-49', (string) $x->bitwise_leftShift(0));
        $this->assertSame('-4', (string) $x->bitwise_rightShift(4));
        $this->assertSame('-1', (string) $x->bitwise_rightShift(6));
        $this->assertSame('-49', (string) $x->bitwise_rightShift(0));
        $this->assertSame('-3', (string) $this->getInstance('-48')->bitwise_rightShift(4));
        $this->assertSame('-1', (string) $this->getInstance('-1')->bitwise_rightShift(100));
    }

    public function testBitwiseSplitOfANegativeNumber(): void
    {
        $parts = $this->getInstance('-49')->bitwise_split(4);

        $this->assertSame(['3', '1'], array_map(strval(...), $parts));
    }

    public function testSerializable(): void
    {
        $x = $this->getInstance('18446744073709551616');
        $y = unserialize(serialize($x));

        $this->assertTrue($x->equals($y));
        $this->assertTrue($y->equals($x));

        $this->assertSame('18446744073709551616', (string) $x);
        $this->assertSame('18446744073709551616', (string) $y);
    }

    public function testClone(): void
    {
        $x = $this->getInstance('18446744073709551616');
        $y = clone $x;

        $this->assertTrue($x->equals($y));
        $this->assertTrue($y->equals($x));

        $this->assertSame('18446744073709551616', (string) $x);
        $this->assertSame('18446744073709551616', (string) $y);
    }

    public function testRandomTwoArgument(): void
    {
        $min = $this->getInstance(0);
        $max = $this->getInstance('18446744073709551616');

        $class = static::getStaticClass();
        $rand1 = $class::randomRange($min, $max);
        // technically $rand1 can equal $min but with the $min and $max we've
        // chosen it's just not that likely
        $this->assertGreaterThan(0, $rand1->compare($min));
        $this->assertLessThan(0, $rand1->compare($max));
    }

    #[Group('github279')]
    public function testDiffieHellmanKeyAgreement(): void
    {
        // "Oakley Group 14" 2048-bit modular exponentiation group as used in
        // SSH2 diffie-hellman-group14-sha1
        $prime = $this->getInstance(
            'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1' .
            '29024E088A67CC74020BBEA63B139B22514A08798E3404DD' .
            'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245' .
            'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
            'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D' .
            'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' .
            '83655D23DCA3AD961C62F356208552BB9ED529077096966D' .
            '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' .
            'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9' .
            'DE2BCBF6955817183995497CEA956AE515D2261898FA0510' .
            '15728E5A8AACAA68FFFFFFFFFFFFFFFF',
            16
        );
        $generator = $this->getInstance(2);

        /*
        Code for generation of $alicePrivate and $bobPrivate.
        $class = static::getStaticClass();
        $one = $this->getInstance(1);
        $max = $one->bitwise_leftShift(512)->subtract($one);
        $alicePrivate = $static::randomRange($one, $max);
        $bobPrivate = $static::randomRange($one, $max);
        var_dump($alicePrivate->toHex(), $bobPrivate->toHex());
        */

        $alicePrivate = $this->getInstance(
            '22606EDA7960458BC9D65F46DD96F114F9A004F0493C1F26' .
            '2139D2C8063B733162E876182CA3BF063AB1A167ABDB7F03' .
            'E0A225A6205660439F6CE46D252069FF',
            16
        );
        $bobPrivate = $this->getInstance(
            '6E3EFA13A96025D63E4B0D88A09B3A46DDFE9DD3BC9D1655' .
            '4898C02B4AC181F0CEB4E818664B12F02C71A07215C400F9' .
            '88352A4779F3E88836F7C3D3B3C739DE',
            16
        );

        $alicePublic = $generator->modPow($alicePrivate, $prime);
        $bobPublic =  $generator->modPow($bobPrivate, $prime);

        $aliceShared = $bobPublic->modPow($alicePrivate, $prime);
        $bobShared = $alicePublic->modPow($bobPrivate, $prime);

        $this->assertTrue(
            $aliceShared->equals($bobShared),
            'Failed asserting that Alice and Bob share the same BigInteger.'
        );
    }

    public function testDebugInfo(): void
    {
        $num = $this->getInstance(50);
        $str = print_r($num, true);
        $this->assertStringContainsString('[value] => 0x32', $str);
    }

    public function testPrecision(): void
    {
        $a = $this->getInstance(51);
        $this->assertSame(-1, $a->getPrecision());
        $b = $a;
        $c = clone $a;
        $b->setPrecision(1);
        $this->assertSame(1, $a->getPrecision());
        $this->assertSame('1', "$a");
        $this->assertSame(1, $b->getPrecision());
        $this->assertSame('1', "$b");
        $this->assertSame(-1, $c->getPrecision());
        $this->assertSame('51', "$c");
    }

    #[Group('github954')]
    public function testSlidingWindow(): void
    {
        $e = $this->getInstance(str_repeat('1', 1794), 2);
        $x = $this->getInstance(1);
        $n = $this->getInstance(2);
        $this->assertSame('1', $x->powMod($e, $n)->toString());
    }

    public function testRoot(): void
    {
        $bigInteger = $this->getInstance('64000000'); // (20^2)^3
        $bigInteger = $bigInteger->root();
        $this->assertSame('8000', (string) $bigInteger);
        $bigInteger = $bigInteger->root(3);
        $this->assertSame('20', (string) $bigInteger);
    }

    #[Group('github2187')]
    #[DataProvider('rootRoundingProvider')]
    public function testRootRounding(string $value, int $degree, string $expected): void
    {
        $this->assertSame($expected, (string) $this->getInstance($value)->root($degree));
    }

    /**
     * @return list<array{string, int, string}>
     */
    public static function rootRoundingProvider(): array
    {
        return [
            ['0', 2, '0'],
            ['1', 2, '1'],
            ['2', 2, '1'],
            ['3', 1, '3'],
            ['5', 2, '2'],
            ['8', 2, '2'],
            ['9', 2, '3'],
            ['15', 3, '2'],
            ['26', 3, '2'],
            ['27', 2, '5'],
            ['27', 3, '3'],
            ['124', 3, '4'],
            ['125', 3, '5'],
            ['126', 3, '5'],
            ['256', 2, '16'],
            ['1000000', 6, '10'],
        ];
    }

    public function testPow(): void
    {
        $bigInteger = $this->getInstance('20');
        $two = $this->getInstance('2');
        $three = $this->getInstance('3');
        $bigInteger = $bigInteger->pow($two);
        $this->assertSame('400', (string) $bigInteger);
        $bigInteger = $bigInteger->pow($three);
        $this->assertSame('64000000', (string) $bigInteger); // (20^2)^3
    }

    public function testMax(): void
    {
        $class = static::getStaticClass();
        $min = $this->getInstance('20');
        $max = $this->getInstance('20000');
        $this->assertSame((string) $max, (string) $class::max($min, $max));
        $this->assertSame((string) $max, (string) $class::max($max, $min));
    }

    public function testMin(): void
    {
        $class = static::getStaticClass();
        $min = $this->getInstance('20');
        $max = $this->getInstance('20000');
        $this->assertSame((string) $min, (string) $class::min($min, $max));
        $this->assertSame((string) $min, (string) $class::min($max, $min));
    }

    public function testMinMaxWithOneOperand(): void
    {
        $class = static::getStaticClass();
        $num = $this->getInstance('20');
        $this->assertSame('20', (string) $class::min($num));
        $this->assertSame('20', (string) $class::max($num));
    }

    public function testMinMaxWithSeveralOperands(): void
    {
        $class = static::getStaticClass();
        $nums = [$this->getInstance('300'), $this->getInstance('-5'), $this->getInstance('20000'), $this->getInstance('20')];
        $this->assertSame('-5', (string) $class::min(...$nums));
        $this->assertSame('20000', (string) $class::max(...$nums));
    }

    public function testMinWithoutOperands(): void
    {
        $class = static::getStaticClass();
        $this->expectException(InvalidArgumentException::class);
        $class::min();
    }

    public function testMaxWithoutOperands(): void
    {
        $class = static::getStaticClass();
        $this->expectException(InvalidArgumentException::class);
        $class::max();
    }

    public function testScan1divide(): void
    {
        $class = static::getStaticClass();

        // p - 1 for secp224r1 is 2**96 * (2**128 - 1), so its trailing zeros span more than one limb
        $r = $this->getInstance('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000000', 16);
        $this->assertSame(96, $class::scan1divide($r));
        $this->assertSame(str_repeat('F', 32), strtoupper($r->toHex()));

        $r = $this->getInstance('1' . str_repeat('0', 62), 2);
        $this->assertSame(62, $class::scan1divide($r));
        $this->assertSame('1', (string) $r);

        $r = $this->getInstance('12');
        $this->assertSame(2, $class::scan1divide($r));
        $this->assertSame('3', (string) $r);

        $r = $this->getInstance('7');
        $this->assertSame(0, $class::scan1divide($r));
        $this->assertSame('7', (string) $r);
    }

    public function testRandomPrime(): void
    {
        $class = static::getStaticClass();
        $prime = $class::randomPrime(128);
        $this->assertSame(128, $prime->getLength());
    }

    #[Group('github1260')]
    public function testZeros(): void
    {
        $a = $this->getInstance();
        $b = $this->getInstance('00', 16);
        $this->assertTrue($a->equals($b));
    }

    #[Group('github1264')]
    public function test48ToHex(): void
    {
        $temp = $this->getInstance(48);
        $this->assertSame('30', $temp->toHex(true));
    }

    public function testZeroBase10(): void
    {
        $temp = $this->getInstance('00');
        $this->assertSame('0', $temp->toString());

        $temp = $this->getInstance('-0');
        $this->assertSame('0', $temp->toString());
    }

    public function testNegativePrecision(): void
    {
        $vals = [
            '-9223372036854775808', // eg. 8000 0000 0000 0000
            '-1',
        ];
        foreach ($vals as $val) {
            $x = $this->getInstance($val);
            $x->setPrecision(64); // ie. 8 bytes
            $this->assertSame($val, "$x");
            $r = $x->toBytes(true);
            $this->assertSame(8, strlen($r));
            $x2 = $this->getInstance($r, -256);
            $this->assertSame(0, $x->compare($x2));
        }
    }

    public function testPrecisionMaskingANegativeNumberToZero(): void
    {
        $x = $this->getInstance('-128');
        $x->setPrecision(8);
        $zero = $this->getInstance(0);

        $y = $x->multiply($this->getInstance(2));
        $this->assertSame('0', $y->toString());
        $this->assertTrue($y->equals($zero));

        $y = $x->bitwise_leftShift(1);
        $this->assertSame('0', $y->toString());
        $this->assertTrue($y->equals($zero));
    }

    /**
     * @return list<array{int, int, string, int}>
     */
    public static function providePrecisionsThatAreNotWholeBytes(): array
    {
        return [
            [0b10000101011, 13, '042b', 0b1101111010100],
            [0b10000101011, 11, '042b', 0b01111010100],
            [0b11111, 5, '1f', 0],
            [0, 5, '00', 0b11111],
            [0, 9, '0000', 0b111111111],
            [0, 16, '0000', 0xFFFF],
        ];
    }

    #[DataProvider('providePrecisionsThatAreNotWholeBytes')]
    public function testToHexAndBitwiseNOTWithPrecision(int $value, int $precision, string $hex, int $not): void
    {
        $x = $this->getInstance($value);
        $x->setPrecision($precision);

        $this->assertSame($hex, $x->toHex());
        $this->assertSame((string) $not, $x->bitwise_not()->toString());
    }

    /**
     * @return list<array{int, int, int, int}>
     */
    public static function provideRotations(): array
    {
        return [
            [0b1101101, 8, 3, 0b01101011],
            [0b1101101, 8, 11, 0b01101011],
            [0b1101101, 8, -5, 0b01101011],
            [0b1101101, 8, -21, 0b01101011],
            [0b10000101011, 13, 4, 0b0001010110010],
            [0b10000101011, 13, -22, 0b0001010110010],
            [0, 8, 3, 0],
            [0b1100101, -1, 2, 0b0010111],
            [0b1100101, -1, -19, 0b0010111],
            [0, -1, 3, 0],
        ];
    }

    #[DataProvider('provideRotations')]
    public function testBitwiseRotate(int $value, int $precision, int $shift, int $expected): void
    {
        $x = $this->getInstance($value);
        $x->setPrecision($precision);

        $this->assertSame((string) $expected, $x->bitwise_leftRotate($shift)->toString());
        $this->assertSame((string) $expected, $x->bitwise_rightRotate(-$shift)->toString());
    }

    public function testPrecisionMaskingTheTopDigit(): void
    {
        $x = $this->getInstance('4294967301'); // 2**32 + 5
        $x->setPrecision(32);
        $five = $this->getInstance(5);

        $this->assertTrue($x->equals($five));
        $this->assertSame(0, $x->compare($five));
    }

    public function testHexWithNewLines(): void
    {
        $x = $this->getInstance('0xE932AC92252F585B3A80A4DD76A897C8B7652952FE788F6EC8DD640587A1EE5647670A8AD
4C2BE0F9FA6E49C605ADF77B5174230AF7BD50E5D6D6D6D28CCF0A886A514CC72E51D209CC7
72A52EF419F6A953F3135929588EBE9B351FCA61CED78F346FE00DBB6306E5C2A4C6DFC3779
AF85AB417371CF34D8387B9B30AE46D7A5FF5A655B8D8455F1B94AE736989D60A6F2FD5CADB
FFBD504C5A756A2E6BB5CECC13BCA7503F6DF8B52ACE5C410997E98809DB4DC30D943DE4E81
2A47553DCE54844A78E36401D13F77DC650619FED88D8B3926E3D8E319C80C744779AC5D6AB
E252896950917476ECE5E8FC27D5F053D6018D91B502C4787558A002B9283DA7', 16);

        $y = $this->getInstance('0xE932AC92252F585B3A80A4DD76A897C8B7652952FE788F6EC8DD640587A1EE5647670A8AD', 16);
        $this->assertSame("$x", "$y");
    }

    #[Group('github2086')]
    public function testModPowNegativeBase(): void
    {
        $a = $this->getInstance('-9');
        $b = $this->getInstance('1024');
        $c = $this->getInstance('123');
        $d = $a->modPow($b, $c);

        $this->assertSame('42', (string) $d);

        $b = $this->getInstance('1023');
        $d = $a->modPow($b, $c);

        $this->assertSame('9', (string) $d);
    }

    #[Group('github2113')]
    public function testPHP85ChrDeprecation(): void
    {
        $a = $this->getInstance('999999999');
        $this->assertSame('3b9ac9ff', $a->toHex());
    }

    public function testEmptyStringLength(): void
    {
        $a = $this->getInstance('');
        $this->assertSame(0, $a->getLengthInBytes());
    }

    public function testBitwiseSplit(): void
    {
        $a = $this->getInstance();
        $b = $a->bitwise_split(1);
        $this->assertCount(0, $b);

        $x = $this->getInstance('302231454903657293676545'); // 2^78 + 1
        $chunks = $x->bitwise_split(39);
        $chunks = array_map(strval(...), $chunks);
        $this->assertSame(['1', '0', '1'], $chunks);
    }

    public function testRecurringModuloFunction(): void
    {
        // moduli shorter than 5 digits use a separate code path in BCMath's EvalBarrett
        $reduce = $this->getInstance(17)->createRecurringModuloFunction();
        $this->assertSame('4', (string) $reduce($this->getInstance(123)));

        // 40 digits = 5 limbs on both PHP64 and PHP32; an odd limb count used to make
        // EvalBarrett return the remainder shifted up by one limb for inputs >= m^2
        $m = $this->getInstance('1000000000000000000000000000000000000049');
        $reduce = $m->createRecurringModuloFunction();
        $expected = $this->getInstance(12345);

        // input < m^2: the regular Barrett path
        $x = $m->multiply($this->getInstance(7))->add($expected);
        $this->assertSame('12345', (string) $reduce($x));

        // input >= m^2: the "too big for Barrett" fallback
        $x = $m->multiply($m)->multiply($m)->add($expected);
        $this->assertSame('12345', (string) $reduce($x));

        // power-of-two moduli used to make PHP's EvalBarrett return 0
        $m = $this->getInstance(2)->pow($this->getInstance(200));
        $reduce = $m->createRecurringModuloFunction();
        $this->assertSame('243', (string) $reduce($this->getInstance(243)));
    }

    public function testRecurringModuloFunctionWithKnownRemainders(): void
    {
        // in hex digits, for moduli with an odd and an even number of 26-bit and 31-bit limbs
        foreach ([1, 4, 13, 26, 31, 32, 38, 39, 46, 47, 64, 65, 96, 130] as $length) {
            $digits = str_repeat(hash('sha512', "modulus $length"), 3);
            foreach (['f' . substr($digits, 1, $length - 1), str_repeat('f', $length), '8' . str_repeat('0', $length - 1)] as $modulus) {
                $m = $this->getInstance($modulus, 16);
                $reduce = $m->createRecurringModuloFunction();
                foreach ([$this->getInstance(), $m->subtract($this->getInstance(1))] as $remainder) {
                    foreach ([0, 1, $length - 1, $length, 2 * $length] as $size) {
                        foreach ([substr($digits, 0, $size), str_repeat('f', $size)] as $quotient) {
                            $x = $this->getInstance($quotient, 16)->multiply($m)->add($remainder);
                            $this->assertSame($remainder->toHex(), $reduce($x)->toHex(), "$quotient * $modulus + $remainder");
                        }
                    }
                }
            }
        }
    }

    public function testRecurringModuloFunctionEvalBarrett(): void
    {
        $class = static::getStaticClass();
        if (!method_exists($class, 'setModExpEngine')) {
            self::markTestSkipped('Modular exponentiation engines are selected per engine.');
        }
        try {
            $class::setModExpEngine('Reductions\EvalBarrett');
        } catch (BadConfigurationException) {
            self::markTestSkipped('This engine has no EvalBarrett reduction.');
        }

        try {
            $this->testRecurringModuloFunction();
            $this->testRecurringModuloFunctionWithKnownRemainders();
        } finally {
            // restore whatever modular exponentiation engine this test class uses
            static::setUpBeforeClass();
        }
    }

    public function testPowModMontgomery(): void
    {
        $class = static::getStaticClass();
        if (!method_exists($class, 'setModExpEngine')) {
            self::markTestSkipped('Modular exponentiation engines are selected per engine.');
        }
        try {
            $class::setModExpEngine('Reductions\Montgomery');
        } catch (BadConfigurationException) {
            self::markTestSkipped('This engine has no Montgomery reduction.');
        }

        $vectors = [
            // the result needs a final subtraction, or has to go without one
            ['cddf', 'cf7d22f7', 'c853', '7286'],
            ['c56314', '9112bba8711c0aa3', '83e213', '5f7f01'],
            ['ac4f', 'ca434a4f', 'ebb1', '4cd1'],
            ['a92456', '867d93592fd7fb37', 'e4d7f9', 'df2142'],
            // the second modulus is a number that was reduced by the first one
            ['02', '03', '65', '08'],
            ['02', '09', '3b', '28'],
            ['02', '07', '65', '1b'],
            ['02', '09', '09', '08'],
        ];

        try {
            foreach ($vectors as [$base, $exponent, $modulus, $expected]) {
                $result = $this->getInstance($base, 16)->powMod($this->getInstance($exponent, 16), $this->getInstance($modulus, 16));
                $this->assertSame($expected, $result->toHex());
            }
        } finally {
            static::setUpBeforeClass();
        }
    }

    public function testDivideByZero(): void
    {
        $this->expectException(DivisionByZeroException::class);
        $this->getInstance(5)->divide($this->getInstance(0));
    }

    public function testPowModZeroModulus(): void
    {
        $this->expectException(DivisionByZeroException::class);
        $this->getInstance(5)->powMod($this->getInstance(3), $this->getInstance(0));
    }

    public function testScan1divideZero(): void
    {
        $class = static::getStaticClass();
        $this->expectException(InvalidArgumentException::class);
        $class::scan1divide($this->getInstance(0));
    }

    public function testNegateZeroStaysZero(): void
    {
        $zero = $this->getInstance(0)->negate();

        $this->assertSame('0', (string) $zero);
        $this->assertFalse($zero->isNegative());
        $this->assertTrue($zero->equals($this->getInstance(0)));
        $this->assertSame(0, $zero->compare($this->getInstance(0)));
    }

    public function testIsPrimeSmallNumbers(): void
    {
        $primes = [2, 3, 5, 7, 11, 13];
        foreach (range(-3, 14) as $n) {
            $this->assertSame(in_array($n, $primes), $this->getInstance($n)->isPrime(), "isPrime($n)");
        }
    }
}
