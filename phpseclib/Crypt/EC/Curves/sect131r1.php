<?php

/**
 * sect131r1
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

class sect131r1 extends Binary
{
    public const PARAMS = '30818a020101302506072a8648ce3d0102301a0202008306092a8648ce3d0102030330090201020201030201083026041107' .
        'a11b09a76b562144418ff3ff8c2570b804110217c05610884b63b9c6c7291678f9d3410423040081baf91fdf9833c40f9c18' .
        '1343638399078c6e7ea38c001f73c8134b1b4ef9e15002110400000000000000023123953a9464b54d';

    public function __construct()
    {
        $this->setModulo(131, 8, 3, 2, 0);
        $this->setCoefficients(
            '07A11B09A76B562144418FF3FF8C2570B8',
            '0217C05610884B63B9C6C7291678F9D341'
        );
        $this->setBasePoint(
            '0081BAF91FDF9833C40F9C181343638399',
            '078C6E7EA38C001F73C8134B1B4EF9E150'
        );
        $this->setOrder(new BigInteger('0400000000000000023123953A9464B54D', 16));
    }
}
