<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Common\Functions;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Exception\ResourceLimitException;
use phpseclib4\Tests\PhpseclibTestCase;

use function deflate_add;
use function deflate_init;
use function gzcompress;
use function gzencode;
use function inflate_init;
use function random_bytes;
use function str_repeat;
use function strlen;
use function substr;

final class StringsTest extends PhpseclibTestCase
{
    public function testDecompress(): void
    {
        $data = str_repeat('phpseclib', 1000);
        $this->assertSame($data, Strings::decompress(gzencode($data), strlen($data)));
        $this->assertSame($data, Strings::decompress(gzcompress($data), strlen($data)));
        $this->assertSame('', Strings::decompress(gzencode(''), 0));
    }

    public function testDecompressInvalidData(): void
    {
        $this->assertNull(Strings::decompress('', 1000));
        $this->assertNull(Strings::decompress("\x1f\x8bnot gzip", 1000));
        $this->assertNull(Strings::decompress('not zlib', 1000));
        // the compressed stream is cut short
        $this->assertNull(Strings::decompress(substr(gzencode(random_bytes(1000)), 0, -100), 1000));
    }

    public function testDecompressLimit(): void
    {
        $this->expectException(ResourceLimitException::class);

        // 10 MB of zeros compresses to about 10 KB
        Strings::decompress(gzencode(str_repeat("\0", 10 * 1024 * 1024)), 1024 * 1024);
    }

    public function testDecompressOneByteOverLimit(): void
    {
        $this->expectException(ResourceLimitException::class);

        Strings::decompress(gzcompress(str_repeat('a', 1001)), 1000);
    }

    public function testInflateAcrossCalls(): void
    {
        // like SSH2, one compressed stream, flushed after each message, decompressed one message at a time
        $deflate = deflate_init(ZLIB_ENCODING_RAW);
        $inflate = inflate_init(ZLIB_ENCODING_RAW);
        foreach (['first message', str_repeat('second message', 100), 'third message'] as $message) {
            $compressed = deflate_add($deflate, $message, ZLIB_SYNC_FLUSH);
            $this->assertSame($message, Strings::inflate($inflate, $compressed, strlen($message)));
        }
    }

    public function testInflateInvalidData(): void
    {
        $this->assertNull(Strings::inflate(inflate_init(ZLIB_ENCODING_RAW), "\xFF\xFF\xFF\xFF", 1000));
    }

    public function testBits2bin(): void
    {
        $this->assertSame('', Strings::bits2bin(''));
        $this->assertSame('', Strings::bits2bin('000'));
        $this->assertSame("\x01", Strings::bits2bin('0001'));
        $this->assertSame("\x01\x80", Strings::bits2bin('110000000'));

        // the bits are converted 32 or 64 at a time, and each part can start with a 0 or a 1
        for ($length = 1; $length <= 200; ++$length) {
            foreach (['1', '10', '1110010'] as $pattern) {
                $bits = substr(str_repeat($pattern, 200), 0, $length);
                $this->assertSame($bits, Strings::bin2bits(Strings::bits2bin($bits)));
            }
        }
    }
}
