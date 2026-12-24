<?php

/**
 * "PKCS1" (RFC5915) Formatted EC Key Handler
 *
 * PHP version 8.1+
 *
 * Used by File/X509.php
 *
 * Processes keys with the following headers:
 *
 * -----BEGIN EC PRIVATE KEY-----
 * -----BEGIN EC PARAMETERS-----
 *
 * Technically, PKCS1 is for RSA keys, only, but we're using PKCS1 to describe
 * DSA, whose format isn't really formally described anywhere, so might as well
 * use it to describe this, too. PKCS1 is easier to remember than RFC5915, after
 * all. I suppose this could also be named IETF but idk
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\Formats\Keys;

use Exception;
use SensitiveParameter;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\Formats\Keys\PKCS1 as Progenitor;
use phpseclib4\Crypt\EC\BaseCurves\{
    Base as BaseCurve,
    Montgomery as MontgomeryCurve,
    TwistedEdwards as TwistedEdwardsCurve
};
use phpseclib4\Exception\{UnexpectedValueException, UnsupportedCurveException};
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Maps;
use phpseclib4\Math\BigInteger;
use phpseclib4\Math\Common\FiniteField\Integer;

use function chunk_split;
use function is_array;
use function str_contains;
use function strlen;
use function strpos;
use function strspn;
use function substr;

/**
 * "PKCS1" (RFC5915) Formatted EC Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class PKCS1 extends Progenitor
{
    use Common;

    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     curve: BaseCurve,
     * }|array{
     *     curve: BaseCurve,
     *     dA: BigInteger,
     *     QA: list<Integer>,
     * }
     */
    public static function load(
        #[SensitiveParameter] string $key,
        #[SensitiveParameter] ?string $password = null
    ): array {
        self::initialize_static_variables();

        if (str_contains($key, 'BEGIN EC PARAMETERS') && str_contains($key, 'BEGIN EC PRIVATE KEY')) {
            $components = [];

            $decoded = parent::loadHelper(self::extractPEM($key, 'EC PRIVATE KEY'), $password);
            $decoded = ASN1::decodeBER($decoded);
            $ecPrivate = ASN1::map($decoded, Maps\ECPrivateKey::MAP)->toArray(); // @phpstan-ignore method.notFound

            if (isset($ecPrivate['parameters'])) {
                $components['curve'] = self::loadCurveByParam($ecPrivate['parameters']);
            }

            $decoded = parent::loadHelper(self::extractPEM($key, 'EC PARAMETERS'), '');
            $decoded = ASN1::decodeBER($decoded);
            $ecParams = ASN1::map($decoded, Maps\ECParameters::MAP)->toArray();
            $ecParams = self::loadCurveByParam($ecParams);

            // comparing $ecParams and $components['curve'] directly won't work because they'll have different Math\Common\FiniteField classes
            // even if the modulo is the same
            if (isset($components['curve']) && self::encodeParameters($ecParams, false, []) != self::encodeParameters($components['curve'], false, [])) {
                throw new UnexpectedValueException('EC PARAMETERS does not correspond to EC PRIVATE KEY');
            }

            $components['curve'] ??= $ecParams;

            $components['dA'] = new BigInteger((string) $ecPrivate['privateKey'], 256);
            $components['curve']->rangeCheck($components['dA']);
            $components['QA'] = isset($ecPrivate['publicKey']) ?
                self::extractPoint((string) $ecPrivate['publicKey'], $components['curve']) :
                $components['curve']->multiplyPoint($components['curve']->getBasePoint(), $components['dA']);

            return $components;
        }

        $key = parent::loadHelper($key, $password);
        $decoded = ASN1::decodeBER($key);

        try {
            $key = ASN1::map($decoded, Maps\ECParameters::MAP)->toArray();
        } catch (Exception) {
            $key = null;
        }

        if (is_array($key)) {
            return ['curve' => self::loadCurveByParam($key)];
        }

        $key = ASN1::map($decoded, Maps\ECPrivateKey::MAP)->toArray(); // @phpstan-ignore method.notFound
        if (!isset($key['parameters'])) {
            throw new UnexpectedValueException('Key cannot be loaded without parameters');
        }

        $components = [];
        $components['curve'] = self::loadCurveByParam($key['parameters']);
        $components['dA'] = new BigInteger((string) $key['privateKey'], 256);
        $components['curve']->rangeCheck($components['dA']);
        $components['QA'] = isset($key['publicKey']) ?
            self::extractPoint((string) $key['publicKey'], $components['curve']) :
            $components['curve']->multiplyPoint($components['curve']->getBasePoint(), $components['dA']);

        return $components;
    }

    /**
     * Extract a PEM block
     *
     * This used to be done with a regex but certain inputs made the regex take quadratic time
     */
    private static function extractPEM(#[SensitiveParameter] string $key, string $label): string
    {
        $start = strpos($key, "BEGIN $label");
        if ($start === false) {
            throw new UnexpectedValueException("Unable to find $label");
        }
        $end = strpos($key, "END $label", $start);
        if ($end === false) {
            throw new UnexpectedValueException("Unable to find $label");
        }
        $end += strlen("END $label");
        while ($start > 0 && $key[$start - 1] === '-') {
            $start--;
        }
        $end += strspn($key, '-', $end);
        return substr($key, $start, $end - $start);
    }

    /**
     * Convert EC parameters to the appropriate format
     *
     * @param array{namedCurve?: bool, ...} $options
     */
    public static function saveParameters(BaseCurve $curve, array $options = []): string
    {
        self::initialize_static_variables();

        if ($curve instanceof TwistedEdwardsCurve || $curve instanceof MontgomeryCurve) {
            throw new UnsupportedCurveException('TwistedEdwards and Montgomery Curves are not supported');
        }

        $key = self::encodeParameters($curve, false, $options);

        return "-----BEGIN EC PARAMETERS-----\r\n" .
               chunk_split(Strings::base64_encode($key), 64) .
               "-----END EC PARAMETERS-----\r\n";
    }

    /**
     * Convert a private key to the appropriate format.
?     *
     * @param Integer[] $publicKey
     * @param array{encryptionAlgorithm?: string, ...} $options
     */
    public static function savePrivateKey(
        #[SensitiveParameter] BigInteger $privateKey,
        BaseCurve $curve,
        array $publicKey,
        #[SensitiveParameter] ?string $secret = null,
        #[SensitiveParameter] ?string $password = null,
        array $options = []
    ): string {
        self::initialize_static_variables();

        if ($curve instanceof TwistedEdwardsCurve || $curve instanceof MontgomeryCurve) {
            throw new UnsupportedCurveException('TwistedEdwards Curves are not supported');
        }

        $publicKey = "\4" . $publicKey[0]->toBytes() . $publicKey[1]->toBytes();

        $key = [
            'version' => 'ecPrivkeyVer1',
            'privateKey' => $privateKey->toBytes(),
            'parameters' => new ASN1\Element(self::encodeParameters($curve)),
            'publicKey' => "\0" . $publicKey,
        ];

        $key = ASN1::encodeDER($key, Maps\ECPrivateKey::MAP);

        return self::wrapPrivateKey($key, 'EC', $password, $options);
    }
}
