<?php

/**
 * sect113r2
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

class sect113r2 extends Binary
{
    public const PARAMS = '3075020101301c06072a8648ce3d0102301102017106092a8648ce3d010203020201093020040e689918dbec7e5a0dd6dfc0' .
        'aa55c7040e95e9a9ec9b297bd4bf36e059184f041f0401a57a6a7b26ca5ef52fcdb816479700b3adc94ed1fe674c06e695ba' .
        'ba1d020f010000000000000108789b2496af93';

    public function __construct()
    {
        $this->setModulo(113, 9, 0);
        $this->setCoefficients(
            '00689918DBEC7E5A0DD6DFC0AA55C7',
            '0095E9A9EC9B297BD4BF36E059184F'
        );
        $this->setBasePoint(
            '01A57A6A7B26CA5EF52FCDB8164797',
            '00B3ADC94ED1FE674C06E695BABA1D'
        );
        $this->setOrder(new BigInteger('010000000000000108789B2496AF93', 16));
    }
}
