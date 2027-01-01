<?php

/**
 * OpenSSH Formatted EC Key Handler
 *
 * PHP version 8.1+
 *
 * Place in $HOME/.ssh/authorized_keys
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\Formats\Keys;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\Formats\Keys\OpenSSH as Progenitor;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\EC\BaseCurves\Base as BaseCurve;
use phpseclib4\Crypt\EC\Curves\Ed25519;
use phpseclib4\Exception\{
    LengthException,
    UnexpectedValueException,
    UnsupportedCurveException,
    UnsupportedValueException
};
use phpseclib4\File\ASN1\OIDs\Curves;
use phpseclib4\Math\BigInteger;
use phpseclib4\Math\BinaryField\Integer as BinaryInteger;
use phpseclib4\Math\Common\FiniteField\Integer;
use phpseclib4\Math\PrimeField\Integer as PrimeInteger;

use function array_filter;
use function array_keys;
use function base64_encode;
use function class_exists;
use function count;
use function in_array;
use function strlen;

/**
 * OpenSSH Formatted EC Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class OpenSSH extends Progenitor
{
    use Common;

    /**
     * Supported Key Types
     *
     * @var list<string>
     */
    protected static array $types = [
        'ecdsa-sha2-nistp256',
        'ecdsa-sha2-nistp384',
        'ecdsa-sha2-nistp521',
        'ssh-ed25519',
    ];

    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     curve: Ed25519,
     *     dA: BigInteger,
     *     secret: string,
     *     QA: list<Integer>,
     *     comment: string,
     * }|array{
     *     curve: BaseCurve,
     *     dA: BigInteger,
     *     QA: list<Integer>,
     *     comment: string,
     * }|array{
     *     curve: BaseCurve,
     *     QA: list<Integer>,
     *     comment: ?string,
     * }
     */
    public static function load(
        #[\SensitiveParameter] string $key,
        #[\SensitiveParameter] ?string $password = null
    ): array {
        $parsed = parent::load($key, $password);

        if (isset($parsed['paddedKey'])) {
            $paddedKey = $parsed['paddedKey'];
            [$type] = Strings::unpackSSH2('s', $paddedKey);
            if ($type != $parsed['type']) {
                throw new UnexpectedValueException("The public and private keys are not of the same type ($type vs $parsed[type])");
            }
            if ($type == 'ssh-ed25519') {
                [, $key, $comment] = Strings::unpackSSH2('sss', $paddedKey);
                $key = libsodium::load($key);
                $key['comment'] = $comment;
                return $key;
            }
            [$curveName, $publicKey, $privateKey, $comment] = Strings::unpackSSH2('ssis', $paddedKey);
            $curve = self::loadCurveByParam(['namedCurve' => $curveName]);
            $curve->rangeCheck($privateKey);
            return [
                'curve' => $curve,
                'dA' => $privateKey,
                'QA' => self::extractPoint("\0$publicKey", $curve),
                'comment' => $comment,
            ];
        }

        if ($parsed['type'] == 'ssh-ed25519') {
            // RFC 8709 § 4: string "ssh-ed25519", string key (32 bytes)
            [$publicKey] = Strings::unpackSSH2('s', $parsed['publicKey']);
            if (strlen($publicKey) !== 32) {
                throw new UnexpectedValueException('Length of ssh-ed25519 key should be 32');
            }
            if (strlen($parsed['publicKey'])) {
                throw new UnexpectedValueException('Unexpected trailing data after the public key (' . strlen($parsed['publicKey']) . ' bytes)');
            }

            $curve = new Ed25519();
            $qa = self::extractPoint($publicKey, $curve);
        } else {
            // RFC 5656 § 3.1: string "ecdsa-sha2-[identifier]", string [identifier], string Q
            [$curveName, $publicKey] = Strings::unpackSSH2('ss', $parsed['publicKey']);
            if ('ecdsa-sha2-' . $curveName != $parsed['type']) {
                throw new UnexpectedValueException('Key type ' . $parsed['type'] . ' does not match curve ' . $curveName);
            }
            if (strlen($parsed['publicKey'])) {
                throw new UnexpectedValueException('Unexpected trailing data after the public key (' . strlen($parsed['publicKey']) . ' bytes)');
            }
            $curveClass = EC::class . '\Curves\\' . $curveName;
            if (!class_exists($curveClass)) {
                throw new UnsupportedCurveException('Named Curve of ' . $curveName . ' is not supported');
            }
            $curve = new $curveClass();

            $qa = self::extractPoint("\0" . $publicKey, $curve);
        }

        return [
            'curve' => $curve,
            'QA' => $qa,
            'comment' => $parsed['comment'],
        ];
    }

    /**
     * Returns the alias that corresponds to a curve
     */
    private static function getAlias(BaseCurve $curve): string
    {
        self::initialize_static_variables();

        $reflect = new \ReflectionClass($curve);
        $name = $reflect->getShortName();
        if ($name === 'Prime' || $name === 'Binary') {
            throw new UnsupportedCurveException("Specified curves aren't supported");
        }
        if (!isset(Curves::OIDs[$name])) {
            throw new UnsupportedCurveException($name . ' is not a curve that the OpenSSH plugin supports');
        }
        $oid = Curves::OIDs[$name];
        $aliases = array_filter(Curves::OIDs, static fn (string $v): bool => $v === $oid);
        $aliases = array_keys($aliases);

        for ($i = 0; $i < count($aliases); $i++) {
            if (in_array('ecdsa-sha2-' . $aliases[$i], self::$types)) {
                $alias = $aliases[$i];
                break;
            }
        }

        if (!isset($alias)) {
            throw new UnsupportedCurveException($name . ' is not a curve that the OpenSSH plugin supports');
        }

        return $alias;
    }

    /**
     * Convert an EC public key to the appropriate format
     *
     * @param array{0: BinaryInteger|PrimeInteger, 1?: BinaryInteger|PrimeInteger} $publicKey
     * @param array{binary?: bool, comment?: string, ...} $options
     */
    public static function savePublicKey(BaseCurve $curve, array $publicKey, array $options = []): string
    {
        $comment = $options['comment'] ?? self::$comment;

        if ($curve instanceof Ed25519) {
            $key = Strings::packSSH2('ss', 'ssh-ed25519', $curve->encodePoint($publicKey));

            if ($options['binary'] ?? self::$binary) {
                return $key;
            }
            return 'ssh-ed25519 ' . base64_encode($key) . ' ' . $comment;
        }

        $alias = self::getAlias($curve);

        $points = "\4" . $publicKey[0]->toBytes() . $publicKey[1]->toBytes();
        $key = Strings::packSSH2('sss', 'ecdsa-sha2-' . $alias, $alias, $points);

        if ($options['binary'] ?? self::$binary) {
            return $key;
        }

        return 'ecdsa-sha2-' . $alias . ' ' . base64_encode($key) . ' ' . $comment;
    }

    /**
     * Convert a private key to the appropriate format.
     *
     * @param array{0: BinaryInteger|PrimeInteger, 1?: BinaryInteger|PrimeInteger} $publicKey
     * @param array{comment?: string, rounds?: int, ...} $options
     */
    public static function savePrivateKey(
        #[\SensitiveParameter] BigInteger $privateKey,
        BaseCurve $curve,
        array $publicKey,
        #[\SensitiveParameter] ?string $secret = null,
        #[\SensitiveParameter] ?string $password = null,
        array $options = []
    ): string {
        if ($curve instanceof Ed25519) {
            if (!isset($secret)) {
                throw new UnsupportedValueException('Private Key does not have a secret set');
            }
            if (strlen($secret) !== 32) {
                throw new LengthException('Private Key secret is not of the correct length');
            }

            $pubKey = $curve->encodePoint($publicKey);

            $publicKey = Strings::packSSH2('ss', 'ssh-ed25519', $pubKey);
            $privateKey = Strings::packSSH2('sss', 'ssh-ed25519', $pubKey, $secret . $pubKey);

            return self::wrapPrivateKey($publicKey, $privateKey, $password, $options);
        }

        $alias = self::getAlias($curve);

        $points = "\4" . $publicKey[0]->toBytes() . $publicKey[1]->toBytes();
        $publicKey = self::savePublicKey($curve, $publicKey, ['binary' => true]);

        $privateKey = Strings::packSSH2('sssi', 'ecdsa-sha2-' . $alias, $alias, $points, $privateKey);

        return self::wrapPrivateKey($publicKey, $privateKey, $password, $options);
    }
}
