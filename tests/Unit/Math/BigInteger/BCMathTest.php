<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2013-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Math\BigInteger;

use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Math\BigInteger\Engines\BCMath;

use function bcscale;

final class BCMathTest extends TestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!BCMath::isValidEngine()) {
            self::markTestSkipped('BCMath extension is not available.');
        }
        BCMath::setModExpEngine('DefaultEngine');
    }

    public function getInstance(int|string $x = 0, int $base = 10): BCMath
    {
        return new BCMath($x, $base);
    }

    #[Group('github2089')]
    public function testBCSscale(): void
    {
        bcscale(1);
        $number = new BCMath('115792089210356248762697446949407573530086143415290314195533631308867097853951', 10);
        $this->assertTrue($number->isPrime());
        bcscale(0);
    }

    public static function getStaticClass(): string
    {
        return BCMath::class;
    }
}
