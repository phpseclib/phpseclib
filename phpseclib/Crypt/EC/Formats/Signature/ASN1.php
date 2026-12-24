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
use phpseclib4\Exception\UnexpectedValueException;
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
     *     r: \phpseclib4\File\ASN1\Types\Integer,
     *     s: \phpseclib4\File\ASN1\Types\Integer,
     * }
     */
    public static function load(string $sig, ?BaseCurve $curve = null): array
    {
        $decoded = Encoder::decodeBER($sig);
        $components = Encoder::map($decoded, EcdsaSigValue::MAP);
        $components = $components->toArray(); // @phpstan-ignore method.notFound

        // only DER encoded signatures are accepted. if BER encoded signatures were also accepted then a valid signature
        // could be changed into another valid signature by (for example) adding leading zeros to r or s, by using a
        // long-form length or by appending trailing data. OpenSSL started rejecting non-DER signatures for the same
        // reason in response to CVE-2014-8275.
        //
        // see https://nvd.nist.gov/vuln/detail/CVE-2014-8275
        if (!isset($components['r'], $components['s'])) {
            throw new UnexpectedValueException('Unable to decode signature');
        }
        if (!$components['r'] instanceof BigInteger || !$components['s'] instanceof BigInteger) {
            throw new UnexpectedValueException('Unable to decode signature');
        }
        // ASN1\Types\Integer objects keep the bytes they were decoded from and ASN1::encodeDER() reuses those bytes
        // instead of re-encoding them so they're converted to plain BigIntegers first
        $r = new BigInteger($components['r']->toBytes(true), -256);
        $s = new BigInteger($components['s']->toBytes(true), -256);
        if (self::save($r, $s) !== $sig) {
            throw new UnexpectedValueException('Signature is not DER encoded');
        }

        return $components;
    }

    /**
     * Returns a signature in the appropriate format
     */
    public static function save(BigInteger $r, BigInteger $s): string
    {
        return Encoder::encodeDER(['r' => $r, 's' => $s], EcdsaSigValue::MAP);
    }
}
