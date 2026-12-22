<?php

/**
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\Math;

use phpseclib3\Math\BinaryField;
use phpseclib3\Tests\PhpseclibTestCase;

class BinaryFieldTest extends PhpseclibTestCase
{
    public static function badBinaryFieldDegrees()
    {
        return [
            'exponent past the degree' => [[163, 200, 0]],
            'exponent far past the degree' => [[163, 1 << 40, 0]],
            'negative exponent' => [[163, -100000, 0]],
            'degree 0' => [[0, 0]],
            'negative degree' => [[-5, 1, 0]],
        ];
    }

    /**
     * An EC key with explicit characteristic-two parameters sets these from the key; an exponent
     * past the degree grew a string to that many bytes (an out-of-memory fatal error)
     */
    /** @dataProvider badBinaryFieldDegrees */
    public function testBinaryFieldDegreesAreChecked(array $degrees)
    {
        $this->expectException('InvalidArgumentException');
        new BinaryField(...$degrees);
    }

    /**
     * The bytes "100" and "1e2" are different elements, although PHP's == treats them as the same number
     */
    public function testEqualsWithNumericLookingBytes()
    {
        $field = new BinaryField(163, 7, 6, 3, 0);
        $this->assertFalse($field->newInteger('100')->equals($field->newInteger('1e2')));
        $this->assertTrue($field->newInteger('100')->equals($field->newInteger('100')));
    }
}
