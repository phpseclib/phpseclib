<?php

/**
 * ASN1 Signature Handler
 *
 * PHP version 8.1+
 *
 * Handles signatures in the format described in
 * https://tools.ietf.org/html/rfc3279#section-2.2.3
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\Formats\Signature;

use phpseclib4\Crypt\EC\BaseCurves\Base as BaseCurve;
use phpseclib4\File\ASN1 as Encoder;
use phpseclib4\File\ASN1\Maps\EcdsaSigValue;
use phpseclib4\Math\BigInteger;

/**
 * ASN1 Signature Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class ASN1
{
    /**
     * Loads a signature
     *
     * @return array{
     *     r?: \phpseclib4\File\ASN1\Types\Integer|\phpseclib4\File\ASN1\MalformedData,
     *     s?: \phpseclib4\File\ASN1\Types\Integer|\phpseclib4\File\ASN1\MalformedData,
     * }
     */
    public static function load(string $sig, ?BaseCurve $curve = null): array
    {
        $decoded = Encoder::decodeBER($sig);
        $components = Encoder::map($decoded, EcdsaSigValue::MAP);

        return $components->toArray(); // @phpstan-ignore method.notFound
    }

    /**
     * Returns a signature in the appropriate format
     */
    public static function save(BigInteger $r, BigInteger $s): string
    {
        return Encoder::encodeDER(['r' => $r, 's' => $s], EcdsaSigValue::MAP);
    }
}
