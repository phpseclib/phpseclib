<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2017-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Math\BigInteger;

use phpseclib4\Math\BigInteger;

final class DefaultTest extends TestCase
{
    public function getInstance(int|string $x = 0, int $base = 10): BigInteger
    {
        return new BigInteger($x, $base);
    }

    public static function getStaticClass(): string
    {
        return BigInteger::class;
    }
}
