<?php

/**
 * prime192v2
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

use phpseclib4\Crypt\EC\BaseCurves\Prime;
use phpseclib4\Math\BigInteger;

class prime192v2 extends Prime
{
    public const PARAMS = '3081ad020101302406072a8648ce3d0101021900fffffffffffffffffffffffffffffffeffffffffffffffff30340418ffff' .
        'fffffffffffffffffffffffffffefffffffffffffffc0418cc22d6dfb95c6b25e49c0d6364a4e5980c393aa21668d9530431' .
        '04eea2bae7e1497842f2de7769cfe9c989c072ad696f48034a6574d11d69b6ec7a672bb82a083df2f2b0847de970b2de1502' .
        '1900fffffffffffffffffffffffe5fb1a724dc80418648d8dd31';

    public function __construct()
    {
        $this->setModulo(new BigInteger('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF', 16));
        $this->setCoefficients(
            new BigInteger('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC', 16),
            new BigInteger('CC22D6DFB95C6B25E49C0D6364A4E5980C393AA21668D953', 16)
        );
        $this->setBasePoint(
            new BigInteger('EEA2BAE7E1497842F2DE7769CFE9C989C072AD696F48034A', 16),
            new BigInteger('6574D11D69B6EC7A672BB82A083DF2F2B0847DE970B2DE15', 16)
        );
        $this->setOrder(new BigInteger('FFFFFFFFFFFFFFFFFFFFFFFE5FB1A724DC80418648D8DD31', 16));
    }
}
