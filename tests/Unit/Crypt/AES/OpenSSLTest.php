<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2014-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\AES;

use phpseclib4\Crypt\AES;
use phpseclib4\Crypt\Rijndael;

use function array_filter;
use function array_values;
use function in_array;
use function str_repeat;

final class OpenSSLTest extends TestCase
{
    protected function setUp(): void
    {
        $this->engine = 'OpenSSL';
    }

    /**
     * @return list<array{string, string, string, string}>
     */
    public static function continuousBufferCombos(): array
    {
        return self::withoutOFB8(parent::continuousBufferCombos());
    }

    /**
     * @return list<array{string, string, list<int>}>
     */
    public static function continuousBufferBatteryCombos(): array
    {
        return self::withoutOFB8(parent::continuousBufferBatteryCombos());
    }

    /**
     * @return list<array{string, string, list<int>}>
     */
    public static function continuousBufferBatteryCombosWithoutSingleCombos(): array
    {
        return self::withoutOFB8(parent::continuousBufferBatteryCombosWithoutSingleCombos());
    }

    /**
     * OpenSSL has no OFB8 mode, so these combos could only ever be skipped.
     *
     * @template T of array<mixed>
     * @param array<int, T> $combos
     * @return list<T>
     */
    private static function withoutOFB8(array $combos): array
    {
        return array_values(array_filter($combos, static fn (array $combo): bool => !in_array('ofb8', $combo, true)));
    }

    public function testBlockLength(): void
    {
        $aes = new Rijndael('cbc');
        $aes->setBlockLength(256);
        $aes->setKey(str_repeat('x', 16));

        $this->assertFalse($aes->isValidEngine('OpenSSL'));
    }

    public function testOFBUsesOpenSSLOFBMode(): void
    {
        $mode = self::callFunc(new AES('ofb'), 'openssl_translate_mode');

        $this->assertSame('ofb', $mode);
    }
}
