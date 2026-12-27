<?php

/**
 * sect163r2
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

class sect163r2 extends Binary
{
    public const PARAMS = '30818a020101302506072a8648ce3d0102301a020200a306092a8648ce3d010203033009020103020106020107301a040101' .
        '0415020a601907b8c953ca1481eb10512f78744a3205fd042b0403f0eba16286a2d57ea0991168d4994637e8343e3600d51f' .
        'bc6c71a0094fa2cdd545b11c5c0c797324f10215040000000000000000000292fe77e70c12a4234c33';

    public function __construct()
    {
        $this->setModulo(163, 7, 6, 3, 0);
        $this->setCoefficients(
            '000000000000000000000000000000000000000001',
            '020A601907B8C953CA1481EB10512F78744A3205FD'
        );
        $this->setBasePoint(
            '03F0EBA16286A2D57EA0991168D4994637E8343E36',
            '00D51FBC6C71A0094FA2CDD545B11C5C0C797324F1'
        );
        $this->setOrder(new BigInteger('040000000000000000000292FE77E70C12A4234C33', 16));
    }
}
