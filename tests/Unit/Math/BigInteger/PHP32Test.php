<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2017-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Math\BigInteger;

use phpseclib4\Math\BigInteger\Engines\PHP32;

final class PHP32Test extends TestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!PHP32::isValidEngine()) {
            self::markTestSkipped('PHP32 engine is not available.');
        }
        PHP32::setModExpEngine('DefaultEngine');
    }

    public function getInstance(int|string $x = 0, int $base = 10): PHP32
    {
        return new PHP32($x, $base);
    }

    public function testInternalRepresentation(): void
    {
        $x = new PHP32('FFFFFFFFFFFFFFFFC90FDA', 16);
        $y = new PHP32("$x");

        $this->assertEquals(self::getVar($x, 'value'), self::getVar($y, 'value'));
    }

    public static function getStaticClass(): string
    {
        return PHP32::class;
    }

    public function testUnnormalizedZero(): void
    {
        // Xdebug's trace mode dumps normalize()'s argument before its zero limbs are stripped (#1930)
        $x = new PHP32();
        self::setVar($x, 'value', [0]);

        $this->assertSame('', $x->toBytes());
    }
}
