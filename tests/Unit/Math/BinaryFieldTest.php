<?php

/**
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Math;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Math\BinaryField;
use phpseclib4\Exception\UnsupportedValueException;
use phpseclib4\Tests\PhpseclibTestCase;

final class BinaryFieldTest extends PhpseclibTestCase
{
    /**
     * @return array<string, array{list<int>}>
     */
    public static function badBinaryFieldDegrees(): array
    {
        return [
            'exponent past the degree' => [[163, 200, 0]],
            'exponent far past the degree' => [[163, PHP_INT_MAX, 0]],
            'negative exponent' => [[163, -100000, 0]],
            'degree 0' => [[0, 0]],
            'negative degree' => [[-5, 1, 0]],
        ];
    }

    /**
     * An EC key with explicit characteristic-two parameters sets these from the key; an exponent
     * past the degree grew a string to that many bytes (an out-of-memory fatal error)
     *
     * @param list<int> $degrees
     */
    #[DataProvider('badBinaryFieldDegrees')]
    public function testBinaryFieldDegreesAreChecked(array $degrees): void
    {
        $this->expectException(UnsupportedValueException::class);
        new BinaryField(...$degrees);
    }

    /**
     * The bytes "100" and "1e2" are different elements, although PHP's == treats them as the same number
     */
    public function testEqualsWithNumericLookingBytes(): void
    {
        $field = new BinaryField(163, 7, 6, 3, 0);
        $this->assertFalse($field->newInteger('100')->equals($field->newInteger('1e2')));
        $this->assertTrue($field->newInteger('100')->equals($field->newInteger('100')));
    }
}
