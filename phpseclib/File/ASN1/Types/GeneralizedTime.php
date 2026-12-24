<?php

/**
 * ASN.1 Generalized Time
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2025-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\ASN1\Types;

use DateTime;

use function array_diff_key;

/**
 * ASN.1 Generalized Time
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class GeneralizedTime extends DateTime implements BaseType
{
    use Common;

    public const TYPE = 24;

    public function __toString(): string
    {
        return $this->format('Y-m-d H:i:s');
    }

    public function __debugInfo(): array
    {
        return array_diff_key((array) $this, ['metadata' => 1]);
    }
}
