<?php

/**
 * sect131r2
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\Curves;

use phpseclib4\Crypt\EC\BaseCurves\Binary;
use phpseclib4\Math\BigInteger;

class sect131r2 extends Binary
{
    public const PARAMS = '30818a020101302506072a8648ce3d0102301a0202008306092a8648ce3d0102030330090201020201030201083026041103' .
        'e5a88919d7cafcbf415f07c2176573b2041104b8266a46c55657ac734ce38f018f21920423040356dcd8f2f95031ad652d23' .
        '951bb366a80648f06d867940a5366d9e265de9eb240f02110400000000000000016954a233049ba98f';

    public function __construct()
    {
        $this->setModulo(131, 8, 3, 2, 0);
        $this->setCoefficients(
            '03E5A88919D7CAFCBF415F07C2176573B2',
            '04B8266A46C55657AC734CE38F018F2192'
        );
        $this->setBasePoint(
            '0356DCD8F2F95031AD652D23951BB366A8',
            '0648F06D867940A5366D9E265DE9EB240F'
        );
        $this->setOrder(new BigInteger('0400000000000000016954A233049BA98F', 16));
    }
}
