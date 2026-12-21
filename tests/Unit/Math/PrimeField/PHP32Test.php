<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2013 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\Math\PrimeField;

use phpseclib3\Math\BigInteger;
use phpseclib3\Math\BigInteger\Engines\PHP32;

class PHP32Test extends TestCase
{
    private static $defaultEngine;

    public static function setUpBeforeClass()
    {
        if (!PHP32::isValidEngine()) {
            self::markTestSkipped('PHP32 extension is not available.');
        }
        self::$defaultEngine = BigInteger::getEngine();
        BigInteger::setEngine('PHP32');
    }

    public static function tearDownAfterClass()
    {
        BigInteger::setEngine(self::$defaultEngine[0], [self::$defaultEngine[1]]);
    }
}
