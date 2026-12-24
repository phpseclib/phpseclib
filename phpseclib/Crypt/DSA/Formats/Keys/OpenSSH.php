<?php

/**
 * OpenSSH Formatted DSA Key Handler
 *
 * PHP version 8.1+
 *
 * Place in $HOME/.ssh/authorized_keys
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\DSA\Formats\Keys;

use SensitiveParameter;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\Formats\Keys\OpenSSH as Progenitor;
use phpseclib4\Exception\{LengthException, UnexpectedValueException};
use phpseclib4\Math\BigInteger;

use function base64_encode;
use function strlen;

/**
 * OpenSSH Formatted DSA Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class OpenSSH extends Progenitor
{
    /**
     * Supported Key Types
     *
     * @var list<string>
     */
    protected static array $types = ['ssh-dss'];

    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     p: BigInteger,
     *     q: BigInteger,
     *     g: BigInteger,
     *     y: BigInteger,
     *     x: BigInteger,
     *     comment: string,
     * }|array{
     *     p: BigInteger,
     *     q: BigInteger,
     *     g: BigInteger,
     *     y: BigInteger,
     *     comment: ?string,
     * }
     */
    public static function load(
        #[SensitiveParameter] string $key,
        #[SensitiveParameter] ?string $password = null
    ): array {
        $parsed = parent::load($key, $password);

        if (isset($parsed['paddedKey'])) {
            [$type] = Strings::unpackSSH2('s', $parsed['paddedKey']);
            if ($type != $parsed['type']) {
                throw new UnexpectedValueException("The public and private keys are not of the same type ($type vs $parsed[type])");
            }

            [$p, $q, $g, $y, $x, $comment] = Strings::unpackSSH2('i5s', $parsed['paddedKey']);

            return ['p' => $p, 'q' => $q, 'g' => $g, 'y' => $y, 'x' => $x, 'comment' => $comment];
        }

        // RFC 4253 § 6.6: string "ssh-dss", mpint p, mpint q, mpint g, mpint y
        [$p, $q, $g, $y] = Strings::unpackSSH2('iiii', $parsed['publicKey']);
        if (strlen($parsed['publicKey'])) {
            throw new UnexpectedValueException('Unexpected trailing data after the public key (' . strlen($parsed['publicKey']) . ' bytes)');
        }

        $comment = $parsed['comment'];

        return ['p' => $p, 'q' => $q, 'g' => $g, 'y' => $y, 'comment' => $comment];
    }

    /**
     * Convert a public key to the appropriate format
     *
     * @param array{binary?: bool, comment?: string, ...} $options
     */
    public static function savePublicKey(
        BigInteger $p,
        BigInteger $q,
        BigInteger $g,
        BigInteger $y,
        array $options = []
    ): string {
        if ($q->getLength() !== 160) {
            throw new LengthException('SSH only supports keys with an N (length of Group Order q) of 160');
        }

        // from <http://tools.ietf.org/html/rfc4253#page-15>:
        // string    "ssh-dss"
        // mpint     p
        // mpint     q
        // mpint     g
        // mpint     y
        $DSAPublicKey = Strings::packSSH2('siiii', 'ssh-dss', $p, $q, $g, $y);

        if ($options['binary'] ?? self::$binary) {
            return $DSAPublicKey;
        }

        $comment = $options['comment'] ?? self::$comment;

        return 'ssh-dss ' . base64_encode($DSAPublicKey) . ' ' . $comment;
    }

    /**
     * Convert a private key to the appropriate format.
     *
     * @param array{comment?: string, rounds?: int, ...} $options
     */
    public static function savePrivateKey(
        BigInteger $p,
        BigInteger $q,
        BigInteger $g,
        BigInteger $y,
        #[SensitiveParameter] BigInteger $x,
        #[SensitiveParameter] ?string $password = null,
        array $options = []
    ): string {
        $publicKey = self::savePublicKey($p, $q, $g, $y, ['binary' => true]);
        $privateKey = Strings::packSSH2('si5', 'ssh-dss', $p, $q, $g, $y, $x);

        return self::wrapPrivateKey($publicKey, $privateKey, $password, $options);
    }
}
