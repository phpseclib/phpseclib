<?php

/**
 * Generic EC Key Parsing Helper functions
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\Formats\Keys;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\BaseCurves\{
    Base as BaseCurve,
    Binary as BinaryCurve,
    Montgomery,
    Prime as PrimeCurve,
    TwistedEdwards as TwistedEdwardsCurve
};
use phpseclib4\Crypt\EC\Curves\Curve25519;
use phpseclib4\Exception\{
    UnexpectedValueException,
    UnsupportedCurveException,
    BadConfigurationException,
    ResourceLimitException
};
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Maps;
use phpseclib4\File\ASN1\OIDs\Curves;
use phpseclib4\Math\BigInteger;
use phpseclib4\Math\BinaryField\Integer as BinaryInteger;
use phpseclib4\Math\Common\FiniteField\Integer;
use phpseclib4\Math\PrimeField\Integer as PrimeInteger;

use function array_pop;
use function array_shift;
use function chr;
use function class_exists;
use function count;
use function function_exists;
use function ltrim;
use function openssl_error_string;
use function openssl_pkey_get_details;
use function openssl_pkey_get_private;
use function ord;
use function preg_match;
use function sodium_crypto_box_publickey_from_secretkey;
use function str_pad;
use function strlen;
use function strrev;

/**
 * Generic EC Key Parsing Helper functions
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
trait Common
{
    /**
     * Use Named Curves
     */
    private static bool $useNamedCurves = true;

    private static bool $oidsLoaded = false;

    private static ?BaseCurve $implicitCurve = null;

    /**
     * Initialize static variables
     */
    private static function initialize_static_variables(): void
    {
        if (!self::$oidsLoaded) {
            ASN1::loadOIDs('Curves');
            ASN1::loadOIDs('EC');
            self::$oidsLoaded = true;
        }
    }

    /**
     * Explicitly set the curve
     *
     * If the key contains an implicit curve phpseclib needs the curve
     * to be explicitly provided
     */
    public static function setImplicitCurve(?BaseCurve $curve): void
    {
        self::$implicitCurve = $curve;
    }

    /**
     * Returns an instance of BaseCurve based
     * on the curve parameters
     *
     * @param array{
     *     namedCurve?: ASN1\Types\OID|string,
     *     implicitCurve?: ASN1\Types\ExplicitNull,
     *     specifiedCurve?: array{
     *         version: ASN1\Types\Integer,
     *         fieldID: array{fieldType: ASN1\Types\OID, parameters?: ASN1\Element|ASN1\Types\BaseType},
     *         curve: array{a: ASN1\Types\OctetString, b: ASN1\Types\OctetString, seed?: ASN1\Types\BitString},
     *         base: ASN1\Types\OctetString,
     *         order: ASN1\Types\Integer,
     *         ...
     *     },
     * } $params
     */
    protected static function loadCurveByParam(array $params): BaseCurve
    {
        if (count($params) > 1) {
            throw new UnexpectedValueException('No parameters are present');
        }
        if (isset($params['namedCurve'])) {
            $curve = '\phpseclib4\Crypt\EC\Curves\\' . $params['namedCurve'];
            if (!class_exists($curve)) {
                throw new UnsupportedCurveException('Named Curve of ' . $params['namedCurve'] . ' is not supported');
            }
            return new $curve();
        }
        if (isset($params['implicitCurve'])) {
            if (!isset(self::$implicitCurve)) {
                throw new UnexpectedValueException('Implicit curves can be provided by calling setImplicitCurve');
            }
            return self::$implicitCurve;
        }
        if (isset($params['specifiedCurve'])) {
            $data = $params['specifiedCurve'];
            switch ($data['fieldID']['fieldType']) {
                case 'prime-field':
                    if (!isset($data['fieldID']['parameters']) || !$data['fieldID']['parameters'] instanceof BigInteger) {
                        throw new UnexpectedValueException('The prime of a prime-field curve must be an integer');
                    }
                    self::checkCurveSize($data['fieldID']['parameters']->getLength(), $data['order']);
                    $curve = new PrimeCurve();
                    $curve->setModulo($data['fieldID']['parameters']);
                    $curve->setCoefficients(
                        new BigInteger((string) $data['curve']['a'], 256),
                        new BigInteger((string) $data['curve']['b'], 256)
                    );
                    $point = self::extractPoint("\0" . $data['base'], $curve);
                    if ($point === []) {
                        throw new UnexpectedValueException('The base point is the point at infinity');
                    }
                    $curve->setBasePoint(...$point);
                    $curve->setOrder($data['order']);
                    return $curve;
                case 'characteristic-two-field':
                    $curve = new BinaryCurve();
                    $params = ASN1::decodeBER($data['fieldID']['parameters']->value);
                    $params = ASN1::map($params, Maps\Characteristic_two::MAP)->toArray(); // @phpstan-ignore method.notFound
                    $modulo = [(int) $params['m']->toString()];
                    switch ($params['basis']) {
                        case 'tpBasis':
                            $modulo[] = (int) $params['parameters']->toString();
                            break;
                        case 'ppBasis':
                            $temp = ASN1::decodeBER($params['parameters']->value);
                            $temp = ASN1::map($temp, Maps\Pentanomial::MAP)->toArray(); // @phpstan-ignore method.notFound
                            $modulo[] = (int) $temp['k3']->toString();
                            $modulo[] = (int) $temp['k2']->toString();
                            $modulo[] = (int) $temp['k1']->toString();
                    }
                    $modulo[] = 0;
                    // BinaryField rejects degrees larger than 571 so this is only needed for the order
                    $curve->setModulo(...$modulo);
                    self::checkCurveSize($modulo[0], $data['order']);
                    $curve->setCoefficients(
                        Strings::bin2hex((string) $data['curve']['a']),
                        Strings::bin2hex((string) $data['curve']['b'])
                    );
                    $point = self::extractPoint("\0" . $data['base'], $curve);
                    if ($point === []) {
                        throw new UnexpectedValueException('The base point is the point at infinity');
                    }
                    $curve->setBasePoint(...$point);
                    $curve->setOrder($data['order']);
                    return $curve;
                default:
                    throw new UnsupportedCurveException('Field Type of ' . $data['fieldID']['fieldType'] . ' is not supported');
            }
        }
        throw new UnexpectedValueException('No valid parameters are present');
    }

    /**
     * Checks that the field and the order of a specified curve aren't excessively large
     *
     * Without these limits, loading a key and verifying a signature with a large enough curve can take minutes. The
     * limits are OpenSSL's. The field can be at most 661 bits:
     *
     * https://github.com/openssl/openssl/blob/openssl-3.4.0/include/openssl/ec.h#L102-L104
     * https://github.com/openssl/openssl/blob/openssl-3.4.0/crypto/ec/ec_asn1.c#L668-L672
     *
     * The order can be at most one bit longer than the field. Per Hasse's theorem, a curve over a field of size q has
     * at most q + 1 + 2*sqrt(q) points, which is less than 2*q for q > 5, and the order of the base point divides the
     * number of points, so a longer order can't be valid:
     *
     * https://en.wikipedia.org/wiki/Hasse%27s_theorem_on_elliptic_curves
     * https://github.com/openssl/openssl/blob/openssl-3.4.0/crypto/ec/ec_asn1.c#L737-L740
     */
    private static function checkCurveSize(int $fieldBits, BigInteger $order): void
    {
        if ($fieldBits > 661) {
            throw new ResourceLimitException('Fields larger than 661 bits are not supported');
        }
        if ($order->getLength() > $fieldBits + 1) {
            throw new ResourceLimitException('The order cannot be more than one bit longer than the field');
        }
    }

    /**
     * Extract points from a string
     *
     * Supports both compressed and uncompressed points
     *
     * @return ($curve is Montgomery ? array{BigInteger} : array{}|array{
     *     BinaryInteger|PrimeInteger,
     *     BinaryInteger|PrimeInteger,
     * })
     */
    public static function extractPoint(string $str, BaseCurve $curve): array
    {
        if ($curve instanceof Montgomery) {
            return [new BigInteger($str, 256)];
        }
        if ($curve instanceof TwistedEdwardsCurve) {
            // first step of point deciding as discussed at the following URL's:
            // https://tools.ietf.org/html/rfc8032#section-5.1.3
            // https://tools.ietf.org/html/rfc8032#section-5.2.3
            if ($str === '') {
                throw new UnexpectedValueException('The point is empty');
            }
            $y = $str;
            $y = strrev($y);
            $sign = (bool) (ord($y[0]) & 0x80);
            $y[0] = $y[0] & chr(0x7F);
            $y = new BigInteger($y, 256);
            if ($y->compare($curve->getModulo()) >= 0) {
                throw new UnexpectedValueException('The Y coordinate should not be >= the modulo');
            }
            $point = $curve->recoverX($y, $sign); // @phpstan-ignore method.notFound (Concrete Ed25519/Ed448 curves provide recoverX().)
            if (!$curve->verifyPoint($point)) {
                throw new UnexpectedValueException('Unable to verify that point exists on curve');
            }
            return $point;
        }

        // the first byte of a bit string represents the number of bits in the last byte that are to be ignored but,
        // currently, bit strings wanting a non-zero amount of bits trimmed are not supported
        if (($val = Strings::shift($str)) !== "\0") {
            throw new UnexpectedValueException('extractPoint expects the first byte to be null - not ' . Strings::bin2hex($val));
        }
        if ($str === "\0") {
            return [];
        }

        $keylen = strlen($str);
        $order = $curve->getLengthInBytes();
        // point compression is being used
        if ($keylen === $order + 1) {
            return $curve->derivePoint($str); // @phpstan-ignore method.notFound (Earlier family checks leave Prime/Binary implementations, which provide derivePoint().)
        }

        // point compression is not being used
        if ($keylen === 2 * $order + 1) {
            preg_match("#(.)(.{{$order}})(.{{$order}})#s", $str, $matches);
            [, $w, $x, $y] = $matches;
            if ($w !== "\4") {
                throw new UnexpectedValueException('The first byte of an uncompressed point should be 04 - not ' . Strings::bin2hex($val));
            }
            $point = [
                $curve->convertInteger(new BigInteger($x, 256)),
                $curve->convertInteger(new BigInteger($y, 256)),
            ];

            if (!$curve->verifyPoint($point)) { // @phpstan-ignore method.notFound (The guarded point-decoding path uses families implementing verifyPoint().)
                throw new UnexpectedValueException('Unable to verify that point exists on curve');
            }

            return $point;
        }

        throw new UnexpectedValueException('The string representation of the points is not of an appropriate length');
    }

    /**
     * Encode Parameters
     *
     * @param array{namedCurve?: bool, ...} $options
     * @return string|array{namedCurve: string}|array{
     *     specifiedCurve: array{
     *         version: string,
     *         fieldID: array{fieldType: string, parameters: ASN1\Element|BigInteger},
     *         curve: array{a: string, b: string},
     *         base: string,
     *         order: BigInteger,
     *     },
     * }
     * @todo Maybe at some point this could be moved to __toString() for each of the curves?
     */
    private static function encodeParameters(BaseCurve $curve, bool $returnArray = false, array $options = []): string|array
    {
        $useNamedCurves = $options['namedCurve'] ?? self::$useNamedCurves;

        $reflect = new \ReflectionClass($curve);
        $name = $reflect->getShortName();
        if ($useNamedCurves) {
            if (isset(Curves::OIDs[$name])) {
                if ($reflect->isFinal()) {
                    $reflect = $reflect->getParentClass();
                    $name = $reflect->getShortName();
                }
                return $returnArray ?
                    ['namedCurve' => $name] :
                    ASN1::encodeDER(['namedCurve' => $name], Maps\ECParameters::MAP);
            }
            foreach (new \DirectoryIterator(__DIR__ . '/../../Curves/') as $file) {
                if ($file->getExtension() !== 'php') {
                    continue;
                }
                $testName = $file->getBasename('.php');
                $class = 'phpseclib4\Crypt\EC\Curves\\' . $testName;
                $reflect = new \ReflectionClass($class);
                if ($reflect->isFinal()) {
                    continue;
                }
                $candidate = new $class();
                switch ($name) {
                    case 'Prime':
                        if (!$candidate instanceof PrimeCurve) {
                            break;
                        }
                        if (!$candidate->getModulo()->equals($curve->getModulo())) { // @phpstan-ignore method.notFound (BI-014: internal specified-curve decoding supplies the built-in Prime class here, which defines getModulo().)
                            break;
                        }
                        if ($candidate->getA()->toBytes() != $curve->getA()->toBytes()) { // @phpstan-ignore method.notFound (BI-014: internal specified-curve decoding supplies the built-in Prime class here, which defines getA().)
                            break;
                        }
                        if ($candidate->getB()->toBytes() != $curve->getB()->toBytes()) { // @phpstan-ignore method.notFound (BI-014: internal specified-curve decoding supplies the built-in Prime class here, which defines getB().)
                            break;
                        }

                        [$candidateX, $candidateY] = $candidate->getBasePoint();
                        [$curveX, $curveY] = $curve->getBasePoint();
                        if ($candidateX->toBytes() != $curveX->toBytes()) {
                            break;
                        }
                        if ($candidateY->toBytes() != $curveY->toBytes()) {
                            break;
                        }

                        return $returnArray ?
                            ['namedCurve' => $testName] :
                            ASN1::encodeDER(['namedCurve' => $testName], Maps\ECParameters::MAP);
                    case 'Binary':
                        if (!$candidate instanceof BinaryCurve) {
                            break;
                        }
                        if ($candidate->getModulo() != $curve->getModulo()) { // @phpstan-ignore method.notFound (BI-014: internal specified-curve decoding supplies the built-in Binary class here, which defines getModulo().)
                            break;
                        }
                        if ($candidate->getA()->toBytes() != $curve->getA()->toBytes()) { // @phpstan-ignore method.notFound (BI-014: internal specified-curve decoding supplies the built-in Binary class here, which defines getA().)
                            break;
                        }
                        if ($candidate->getB()->toBytes() != $curve->getB()->toBytes()) { // @phpstan-ignore method.notFound (BI-014: internal specified-curve decoding supplies the built-in Binary class here, which defines getB().)
                            break;
                        }

                        [$candidateX, $candidateY] = $candidate->getBasePoint();
                        [$curveX, $curveY] = $curve->getBasePoint();
                        if ($candidateX->toBytes() != $curveX->toBytes()) {
                            break;
                        }
                        if ($candidateY->toBytes() != $curveY->toBytes()) {
                            break;
                        }

                        return $returnArray ?
                            ['namedCurve' => $testName] :
                            ASN1::encodeDER(['namedCurve' => $testName], Maps\ECParameters::MAP);
                }
            }
        }

        $order = $curve->getOrder();
        $point = $curve->getBasePoint();
        $x = $point[0]->toBytes();
        $y = $point[1]->toBytes();

        if ($curve instanceof PrimeCurve) {
            /*
             * valid versions are:
             *
             * ecdpVer1:
             *   - neither the curve or the base point are generated verifiably randomly.
             * ecdpVer2:
             *   - curve and base point are generated verifiably at random and curve.seed is present
             * ecdpVer3:
             *   - base point is generated verifiably at random but curve is not. curve.seed is present
             */
            // other (optional) parameters can be calculated using the methods discussed at
            // https://crypto.stackexchange.com/q/28947/4520
            $data = [
                'version' => 'ecdpVer1',
                'fieldID' => [
                    'fieldType' => 'prime-field',
                    'parameters' => $curve->getModulo(),
                ],
                'curve' => [
                    'a' => $curve->getA()->toBytes(),
                    'b' => $curve->getB()->toBytes(),
                ],
                'base' => "\4" . $x . $y,
                'order' => $order,
            ];

            return $returnArray ?
                ['specifiedCurve' => $data] :
                ASN1::encodeDER(['specifiedCurve' => $data], Maps\ECParameters::MAP);
        }
        if ($curve instanceof BinaryCurve) {
            $modulo = $curve->getModulo();
            $basis = count($modulo);
            $m = array_shift($modulo);
            array_pop($modulo); // the last parameter should always be 0
            //rsort($modulo);
            switch ($basis) {
                case 3:
                    $basis = 'tpBasis';
                    $modulo = new BigInteger($modulo[0]);
                    break;
                case 5:
                    $basis = 'ppBasis';
                    // these should be in strictly ascending order (hence the commented out rsort above)
                    $modulo = [
                        'k1' => new BigInteger($modulo[2]),
                        'k2' => new BigInteger($modulo[1]),
                        'k3' => new BigInteger($modulo[0]),
                    ];
                    $modulo = ASN1::encodeDER($modulo, Maps\Pentanomial::MAP);
                    $modulo = new ASN1\Element($modulo);
            }
            $params = ASN1::encodeDER([
                'm' => new BigInteger($m),
                'basis' => $basis,
                'parameters' => $modulo,
            ], Maps\Characteristic_two::MAP);
            $params = new ASN1\Element($params);
            $a = ltrim($curve->getA()->toBytes(), "\0");
            if (!strlen($a)) {
                $a = "\0";
            }
            $b = ltrim($curve->getB()->toBytes(), "\0");
            if (!strlen($b)) {
                $b = "\0";
            }
            $data = [
                'version' => 'ecdpVer1',
                'fieldID' => [
                    'fieldType' => 'characteristic-two-field',
                    'parameters' => $params,
                ],
                'curve' => [
                    'a' => $a,
                    'b' => $b,
                ],
                'base' => "\4" . $x . $y,
                'order' => $order,
            ];

            return $returnArray ?
                ['specifiedCurve' => $data] :
                ASN1::encodeDER(['specifiedCurve' => $data], Maps\ECParameters::MAP);
        }

        throw new UnsupportedCurveException('Curve cannot be serialized');
    }

    /**
     * @param array{curve: BaseCurve, dA: BigInteger} $components
     * @return array{Integer}
     */
    private static function deriveMontgomeryPublicKey(#[\SensitiveParameter] array $components): array
    {
        $curve = $components['curve'];
        $dA = $components['dA'];
        $forcedEngine = EC::getForcedEngine();

        $useLibsodium = !isset($forcedEngine) && $curve instanceof Curve25519 && function_exists('sodium_crypto_box_publickey_from_secretkey');
        if ($forcedEngine === 'libsodium') {
            $useLibsodium = true;
            if (!$curve instanceof Curve25519) {
                throw new BadConfigurationException('Engine libsodium is forced but is not supported for Curve448');
            }
            if (!function_exists('sodium_crypto_box_publickey_from_secretkey')) {
                throw new BadConfigurationException('Engine libsodium is forced but not available');
            }
        }

        if ($useLibsodium) {
            // this is equivalent to multiplying the base point (9) by the private key:
            // $r = pack('H*', '0900000000000000000000000000000000000000000000000000000000000000');
            // $QA = sodium_crypto_scalarmult(str_pad($dA->toBytes(), 32, chr(0), STR_PAD_LEFT), $r);
            $QA = sodium_crypto_box_publickey_from_secretkey(str_pad($dA->toBytes(), 32, chr(0), STR_PAD_LEFT));
            return [$components['curve']->convertInteger(new BigInteger(strrev($QA), 256))];
        }

        $useOpenSSL = !isset($forcedEngine) && function_exists('openssl_pkey_get_private');
        if ($forcedEngine === 'OpenSSL') {
            $useOpenSSL = true;
            if (!function_exists('openssl_pkey_get_private')) {
                throw new BadConfigurationException('Engine OpenSSL is forced but is not available');
            }
        }

        if ($useOpenSSL) {
            $pem = PKCS8::savePrivateKey($dA, $curve, []);
            $res = openssl_pkey_get_private($pem);
            if ($res !== false && ($details = openssl_pkey_get_details($res)) !== false) {
                $index = $curve instanceof Curve25519 ? 'x25519' : 'x448';
                return isset($details[$index]['pub_key']) ?
                    [$curve->convertInteger(new BigInteger(strrev($details[$index]['pub_key']), 256))] :
                    PKCS8::load($details['key'])['QA'];
            } elseif ($forcedEngine === 'OpenSSL') {
                throw new BadConfigurationException('Engine OpenSSL is forced but was unable to derive the public key because of ' . openssl_error_string());
            }
        }

        return [$components['curve']->multiplyPoint($components['curve']->getBasePoint(), $components['dA'])[0]];
    }

    /**
     * Use Specified Curve
     *
     * A specified curve has all the coefficients, the base points, etc, explicitly included.
     * A specified curve is a more verbose way of representing a curve
     */
    public static function useSpecifiedCurve(): void
    {
        self::$useNamedCurves = false;
    }

    /**
     * Use Named Curve
     *
     * A named curve does not include any parameters. It is up to the EC parameters to
     * know what the coefficients, the base points, etc, are from the name of the curve.
     * A named curve is a more concise way of representing a curve
     */
    public static function useNamedCurve(): void
    {
        self::$useNamedCurves = true;
    }
}
