<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2013-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionException;

use function constant;
use function define;
use function defined;
use function extension_loaded;
use function fclose;
use function file_exists;
use function filesize;
use function fopen;
use function fwrite;
use function pack;
use function realpath;
use function runkit_constant_redefine;
use function sprintf;
use function str_repeat;
use function str_starts_with;
use function strlen;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

abstract class PhpseclibTestCase extends TestCase
{
    /**
     * @var array<int, string>
     */
    protected array $tempFilesToUnlinkOnTearDown = [];

    public function tearDown(): void
    {
        foreach ($this->tempFilesToUnlinkOnTearDown as $key => $filename) {
            if (!file_exists($filename) || unlink($filename)) {
                unset($this->tempFilesToUnlinkOnTearDown[$key]);
            }
        }
        parent::tearDown();
    }

    /**
     * Creates a temporary file on the local filesystem and returns its path.
     * The $number_of_writes and $bytes_per_write parameters can be used to
     * write $number_of_writes * $bytes_per_write times the character 'a' to the
     * temporary file. All files created using this method will be deleted from
     * the filesystem on tearDown(), i.e. after each test method was run.
     */
    protected function createTempFile(int $number_of_writes = 0, int $bytes_per_write = 0): string
    {
        $filename = tempnam(sys_get_temp_dir(), 'phpseclib-test-');
        $this->assertFileExists($filename);
        $this->tempFilesToUnlinkOnTearDown[] = $filename;
        if ($number_of_writes > 0 && $bytes_per_write > 0) {
            $fp = fopen($filename, 'wb');
            for ($i = 0; $i < $number_of_writes; ++$i) {
                fwrite($fp, str_repeat('a', $bytes_per_write));
            }
            fclose($fp);
            $this->assertSame($number_of_writes * $bytes_per_write, filesize($filename));
        }
        return $filename;
    }

    protected static function ensureConstant(string $constant, int $expected): void
    {
        if (defined($constant)) {
            $value = constant($constant);

            if ($value !== $expected) {
                if (extension_loaded('runkit')) {
                    if (!runkit_constant_redefine($constant, $expected)) {
                        self::markTestSkipped(sprintf(
                            "Failed to redefine constant %s to %s",
                            $constant,
                            $expected
                        ));
                    }
                } else {
                    self::markTestSkipped(sprintf(
                        "Skipping test because constant %s is %s instead of %s",
                        $constant,
                        $value,
                        $expected
                    ));
                }
            }
        } else {
            define($constant, $expected);
        }
    }

    protected static function getVar(object $obj, string $var): mixed
    {
        $reflection = new ReflectionClass($obj::class);
        // private variables are not inherited, climb hierarchy until located
        while (true) {
            try {
                $prop = $reflection->getProperty($var);
                break;
            } catch (ReflectionException $e) {
                $reflection = $reflection->getParentClass();
                if (!$reflection) {
                    throw $e;
                }
            }
        }
        return $prop->getValue($obj);
    }

    protected static function setVar(object $obj, string $var, mixed $value): void
    {
        $reflection = new ReflectionClass($obj::class);
        // private variables are not inherited, climb hierarchy until located
        while (true) {
            try {
                $prop = $reflection->getProperty($var);
                break;
            } catch (ReflectionException $e) {
                $reflection = $reflection->getParentClass();
                if (!$reflection) {
                    throw $e;
                }
            }
        }
        $prop->setValue($obj, $value);
    }

    /**
     * @param array<mixed> $params
     */
    public static function callFunc(object $obj, string $func, array $params = []): mixed
    {
        $reflection = new ReflectionClass($obj::class);
        $method = $reflection->getMethod($func);
        return $method->invokeArgs($method->isStatic() ? null : $obj, $params);
    }

    /**
     * Skips the test unless $class was loaded from this repo's phpseclib directory
     *
     * Call this in any test that uses internals, before using them.
     * phpseclib2_compat and phpseclib3_compat run these tests against their own
     * implementations of the public API, which don't have phpseclib's internals.
     *
     * @param class-string|object $class
     */
    protected static function requireInternals(string|object $class): void
    {
        $reflection = new ReflectionClass($class);
        $dir = realpath(__DIR__ . '/../phpseclib');
        $file = $reflection->getFileName();
        $file = $file === false ? false : realpath($file);
        if ($dir === false || $file === false || !str_starts_with($file, $dir . DIRECTORY_SEPARATOR)) {
            self::markTestSkipped($reflection->getName() . " isn't phpseclib's own so its internals may differ");
        }
    }

    /**
     * Sends unencrypted SSH packets
     *
     * @param resource $server
     * @param string[] $payloads
     */
    protected static function writePackets($server, array $payloads): void
    {
        foreach ($payloads as $payload) {
            $padding = 8 - ((strlen($payload) + 5) % 8);
            $padding += $padding < 4 ? 8 : 0;
            fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
        }
    }
}
