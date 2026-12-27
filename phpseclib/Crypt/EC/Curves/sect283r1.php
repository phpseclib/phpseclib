<?php

/**
 * sect283r1
 *
 * PHP version 8.1+
 *
 * @author    Jim Wiggint  on <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\Curves;

use phpseclib4\Crypt\EC\BaseCurves\Binary;
use phpseclib4\Math\BigInteger;

class sect283r1 extends Binary
{
    public const PARAMS = '3081c6020101302506072a8648ce3d0102301a0202011b06092a8648ce3d01020303300902010502010702010c3029040101' .
        '0424027b680ac8b8596da5a4af8a19a0303fca97fd7645309fa2a581485af6263e313b79a2f504490405f939258db7dd90e1' .
        '934f8c70b0dfec2eed25b8557eac9c80e2e198f8cdbecd86b1205303676854fe24141cb98fe6d4b20d02b4516ff702350edd' .
        'b0826779c813f0df45be8112f4022403ffffffffffffffffffffffffffffffffffef90399660fc938a90165b042a7cefadb3' .
        '07';

    public function __construct()
    {
        $this->setModulo(283, 12, 7, 5, 0);
        $this->setCoefficients(
            '000000000000000000000000000000000000000000000000000000000000000000000001',
            '027B680AC8B8596DA5A4AF8A19A0303FCA97FD7645309FA2A581485AF6263E313B79A2F5'
        );
        $this->setBasePoint(
            '05F939258DB7DD90E1934F8C70B0DFEC2EED25B8557EAC9C80E2E198F8CDBECD86B12053',
            '03676854FE24141CB98FE6D4B20D02B4516FF702350EDDB0826779C813F0DF45BE8112F4'
        );
        $this->setOrder(new BigInteger('03FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEF90399660FC938A90165B042A7CEFADB307', 16));
    }
}
