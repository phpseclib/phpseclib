<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2017-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Math\BigInteger;

use phpseclib4\Math\BigInteger\Engines\PHP32;
use phpseclib4\Math\BigInteger\Engines\PHP64;

final class PHP64Test extends TestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!PHP64::isValidEngine()) {
            self::markTestSkipped('64-bit integers are not available.');
        }
        PHP64::setModExpEngine('DefaultEngine');
    }

    public function getInstance(int|string $x = 0, int $base = 10): PHP64
    {
        return new PHP64($x, $base);
    }

    public function testInternalRepresentation(): void
    {
        $x = new PHP64('FFFFFFFFFFFFFFFFC90FDA', 16);
        $y = new PHP64("$x");

        $this->assertSame(self::getVar($x, 'value'), self::getVar($y, 'value'));
    }

    public static function getStaticClass(): string
    {
        return PHP64::class;
    }

    public function testRecurringModuloFunctionWithAnotherEngine(): void
    {
        $reduce = $this->getInstance(17)->createRecurringModuloFunction();

        // PHP32 has lists of integers too, but with fewer bits in each
        $this->expectException(\TypeError::class);
        $reduce(new PHP32(123));
    }

    public function testUnnormalizedZero(): void
    {
        // Xdebug's trace mode dumps normalize()'s argument before its zero limbs are stripped (#1930)
        $x = new PHP64();
        self::setVar($x, 'value', [0]);

        $this->assertSame('', $x->toBytes());
    }
}
