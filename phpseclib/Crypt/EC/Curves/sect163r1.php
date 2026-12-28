<?php

/**
 * sect163r1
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

class sect163r1 extends Binary
{
    public const PARAMS = '30819e020101302506072a8648ce3d0102301a020200a306092a8648ce3d010203033009020103020106020107302e041507' .
        'b6882caaefa84f9554ff8428bd88e246d2782ae204150713612dcddcb40aab946bda29ca91f73af958afd9042b0403699796' .
        '97ab43897789566789567f787a7876a65400435edb42efafb2989d51fefce3c80988f41ff883021503ffffffffffffffffff' .
        'ff48aab689c29ca710279b';

    public function __construct()
    {
        $this->setModulo(163, 7, 6, 3, 0);
        $this->setCoefficients(
            '07B6882CAAEFA84F9554FF8428BD88E246D2782AE2',
            '0713612DCDDCB40AAB946BDA29CA91F73AF958AFD9'
        );
        $this->setBasePoint(
            '0369979697AB43897789566789567F787A7876A654',
            '00435EDB42EFAFB2989D51FEFCE3C80988F41FF883'
        );
        $this->setOrder(new BigInteger('03FFFFFFFFFFFFFFFFFFFF48AAB689C29CA710279B', 16));
    }
}
