<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt;

use phpseclib4\Crypt\DH;
use phpseclib4\Crypt\DSA;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\RSA;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_filter;
use function array_values;
use function basename;
use function glob;
use function sort;
use function str_starts_with;
use function strrpos;
use function substr;
use function trait_exists;

/**
 * AsymmetricKey only loads the formats that it lists. These tests make sure that those lists match the Formats
 * directories
 */
final class AsymmetricKeyFormatsTest extends PhpseclibTestCase
{
    /**
     * Returns the classes in a Formats directory, skipping traits like EC\Formats\Keys\Common
     *
     * @return list<string>
     */
    private static function getFormatsInDirectory(string $algorithm, string $format): array
    {
        $classes = [];
        foreach (glob(__DIR__ . "/../../../phpseclib/Crypt/$algorithm/Formats/$format/*.php") as $file) {
            $class = "phpseclib4\\Crypt\\$algorithm\\Formats\\$format\\" . basename($file, '.php');
            if (!trait_exists($class)) {
                $classes[] = $class;
            }
        }
        sort($classes);
        return $classes;
    }

    public function testKeyFormats(): void
    {
        foreach ([DH::class, DSA::class, EC::class, RSA::class] as $class) {
            $algorithm = substr($class, strrpos($class, '\\') + 1);
            // formats that other tests added with addFileFormat() stay added so only the built-in ones are compared
            $prefix = "phpseclib4\\Crypt\\$algorithm\\Formats\\Keys\\";
            $listed = array_values(array_filter(
                $class::getSupportedKeyFormats(),
                static fn (string $format): bool => str_starts_with($format, $prefix)
            ));
            sort($listed);
            $this->assertSame(self::getFormatsInDirectory($algorithm, 'Keys'), $listed, $algorithm);
        }
    }

    public function testSignatureFormats(): void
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
