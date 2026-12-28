<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2025-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Math\PrimeField;

use phpseclib4\Math\BigInteger;
use phpseclib4\Math\BigInteger\Engines\GMP;

final class GMPTest extends TestCase
{
    /**
     * @var list<string>
     */
    private static array $defaultEngine;

    public static function setUpBeforeClass(): void
    {
        if (!GMP::isValidEngine()) {
            self::markTestSkipped('GMP extension is not available.');
        }
        self::$defaultEngine = BigInteger::getEngine();
        BigInteger::setEngine('GMP');
    }

    public static function tearDownAfterClass(): void
    {
        BigInteger::setEngine(self::$defaultEngine[0], [self::$defaultEngine[1]]);
    }
}
