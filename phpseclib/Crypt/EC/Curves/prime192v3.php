<?php

/**
 * prime192v3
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

class prime192v3 extends Prime
{
    public const PARAMS = '3081ad020101302406072a8648ce3d0101021900fffffffffffffffffffffffffffffffeffffffffffffffff30340418ffff' .
        'fffffffffffffffffffffffffffefffffffffffffffc041822123dc2395a05caa7423daeccc94760a7d462256bd569160431' .
        '047d29778100c65a1da1783716588dce2b8b4aee8e228f189638a90f22637337334b49dcb66a6dc8f9978aca7648a943b002' .
        '1900ffffffffffffffffffffffff7a62d031c83f4294f640ec13';

    public function __construct()
    {
        $this->setModulo(new BigInteger('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF', 16));
        $this->setCoefficients(
            new BigInteger('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC', 16),
            new BigInteger('22123DC2395A05CAA7423DAECCC94760A7D462256BD56916', 16)
        );
        $this->setBasePoint(
            new BigInteger('7D29778100C65A1DA1783716588DCE2B8B4AEE8E228F1896', 16),
            new BigInteger('38A90F22637337334B49DCB66A6DC8F9978ACA7648A943B0', 16)
        );
        $this->setOrder(new BigInteger('FFFFFFFFFFFFFFFFFFFFFFFF7A62D031C83F4294F640EC13', 16));
    }
}
