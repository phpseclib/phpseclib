<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\Crypt;

use phpseclib3\Crypt\DH;
use phpseclib3\Crypt\DSA;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\RSA;
use phpseclib3\Tests\PhpseclibTestCase;

/**
 * AsymmetricKey only loads the formats that it lists. These tests make sure that those lists match the Formats
 * directories
 */
class AsymmetricKeyFormatsTest extends PhpseclibTestCase
{
    /**
     * Returns the classes in a Formats directory, skipping traits like EC\Formats\Keys\Common
     *
     * @param string $algorithm
     * @param string $format
     * @return array
     */
    private static function getFormatsInDirectory($algorithm, $format)
    {
        $classes = [];
        foreach (glob(__DIR__ . "/../../../phpseclib/Crypt/$algorithm/Formats/$format/*.php") as $file) {
            $class = "phpseclib3\\Crypt\\$algorithm\\Formats\\$format\\" . basename($file, '.php');
            if (!trait_exists($class)) {
                $classes[] = $class;
            }
        }
        sort($classes);
        return $classes;
    }

    public function testKeyFormats()
    {
        foreach ([DH::class, DSA::class, EC::class, RSA::class] as $class) {
            $algorithm = substr($class, strrpos($class, '\\') + 1);
            // formats that other tests added with addFileFormat() stay added so only the built-in ones are compared
            $prefix = "phpseclib3\\Crypt\\$algorithm\\Formats\\Keys\\";
            $listed = array_values(array_filter($class::getSupportedKeyFormats(), function ($format) use ($prefix) {
                return strpos($format, $prefix) === 0;
            }));
            sort($listed);
            $this->assertSame(self::getFormatsInDirectory($algorithm, 'Keys'), $listed, $algorithm);
        }
    }

    public function testSignatureFormats()
    {
        $keys = [
            'DSA' => DSA::createKey(1024, 160),
            'EC' => EC::createKey('secp256r1'),
        ];
        foreach ($keys as $algorithm => $key) {
            foreach (self::getFormatsInDirectory($algorithm, 'Signature') as $class) {
                $name = substr($class, strrpos($class, '\\') + 1);
                // throws an UnsupportedFormatException if the format isn't listed
                $this->assertSame($name, $key->withSignatureFormat($name)->getSignatureFormat());
            }
        }
    }
}
