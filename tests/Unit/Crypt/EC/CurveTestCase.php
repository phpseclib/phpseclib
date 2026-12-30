<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2015 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\Crypt\EC;

use phpseclib3\Tests\PhpseclibTestCase;

abstract class CurveTestCase extends PhpseclibTestCase
{
    public static function curves()
    {
        $curves = [];
        foreach (new \DirectoryIterator(__DIR__ . '/../../../../phpseclib/Crypt/EC/Curves/') as $file) {
            if ($file->getExtension() != 'php') {
                continue;
            }
            $testName = $file->getBasename('.php');
            if ($testName == 'Curve25519' || $testName == 'Curve448') {
                continue;
            }
            $class = 'phpseclib3\Crypt\EC\Curves\\' . $testName;
            $reflect = new \ReflectionClass($class);
            if ($reflect->isFinal()) {
                continue;
            }
            $curves[] = [$testName];
        }

        return $curves;
    }

    /**
     * The binary field curves above 163 bits take seconds each with the PHP engine, and ten times longer on CI.
     */
    protected static function isSlowCurve($name)
    {
        return (bool) preg_match('#^sect(?:193|233|239|283|409|571)#', $name);
    }

    protected static function skipSlowCurves($name)
    {
        if (self::isSlowCurve($name)) {
            self::markTestSkipped('The binary field curves above 163 bits are too slow to test');
        }
    }
}
