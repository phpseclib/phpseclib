<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\EC;

use phpseclib4\Tests\PhpseclibTestCase;

use function preg_match;

abstract class CurveTestCase extends PhpseclibTestCase
{
    /**
     * @return list<array{string}>
     */
    public static function curves(): array
    {
        $curves = [];
        foreach (new \DirectoryIterator(__DIR__ . '/../../../../phpseclib/Crypt/EC/Curves/') as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }
            $testName = $file->getBasename('.php');
            if ($testName === 'Curve25519' || $testName === 'Curve448') {
                continue;
            }
            $class = 'phpseclib4\Crypt\EC\Curves\\' . $testName;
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
    protected static function isSlowCurve(string $name): bool
    {
        return preg_match('#^sect(?:193|233|239|283|409|571)#', $name) === 1;
    }

    protected static function skipSlowCurves(string $name): void
    {
        if (self::isSlowCurve($name)) {
            self::markTestSkipped('The binary field curves above 163 bits are too slow to test');
        }
    }
}
