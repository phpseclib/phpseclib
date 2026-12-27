<?php

/**
 * sect193r2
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

class sect193r2 extends Binary
{
    public const PARAMS = '3081a9020101301d06072a8648ce3d01023012020200c106092a8648ce3d0102030202010f303504190163f35a5137c2ce3e' .
        'a6ed8667190b0bc43ecd69977702709b0418c9bb9e8927d4d64c377e2ab2856a5b16e3efb7f61d4316ae04330400d9b67d19' .
        '2e0367c803f39e1a7e82ca14a651350aae617e8f01ce94335607c304ac29e7defbd9ca01f596f927224cdecf6c0219010000' .
        '000000000000000000015aab561b005413ccd4ee99d5';

    public function __construct()
    {
        $this->setModulo(193, 15, 0);
        $this->setCoefficients(
            '0163F35A5137C2CE3EA6ED8667190B0BC43ECD69977702709B',
            '00C9BB9E8927D4D64C377E2AB2856A5B16E3EFB7F61D4316AE'
        );
        $this->setBasePoint(
            '00D9B67D192E0367C803F39E1A7E82CA14A651350AAE617E8F',
            '01CE94335607C304AC29E7DEFBD9CA01F596F927224CDECF6C'
        );
        $this->setOrder(new BigInteger('010000000000000000000000015AAB561B005413CCD4EE99D5', 16));
    }
}
