<?php

/**
 * OpenSSL Modular Exponentiation Engine
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2017-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Math\BigInteger\Engines;

use phpseclib4\Crypt\RSA\Formats\Keys\PKCS8;
use phpseclib4\Exception\{ResourceLimitException, UnexpectedValueException};
use phpseclib4\Math\BigInteger;

use function extension_loaded;
use function openssl_error_string;
use function openssl_public_encrypt;
use function str_pad;

/**
 * OpenSSL Modular Exponentiation Engine
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class OpenSSL
{
    /**
     * Test for engine validity
     */
    public static function isValidEngine(): bool
    {
        return extension_loaded('openssl') && static::class !== self::class;
    }

    /**
     * Performs modular exponentiation.
     */
    public static function powModHelper(Engine $x, Engine $e, Engine $n): Engine
    {
        // OpenSSL doesn't support moduli larger than 16384 bits and below about 31 bits the overhead of calling OpenSSL makes it
        // slower than the pure-PHP engines. outside of those bounds the pure-PHP engines are used instead
        // https://github.com/openssl/openssl/blob/openssl-3.4.0/crypto/rsa/rsa_ossl.c#L107-L110
        $length = $n->getLength();
        if ($length < 31 || $length > 16384) {
            throw new ResourceLimitException('Only modulo between 31 and 16384 bits are accepted');
        }

        $key = PKCS8::savePublicKey(
            new BigInteger($n),
            new BigInteger($e)
        );

        $plaintext = str_pad($x->toBytes(), $n->getLengthInBytes(), "\0", STR_PAD_LEFT);

        // this is easily prone to failure. if the modulo is a multiple of 2 or 3 or whatever it
        // won't work and you'll get a "failure: error:0906D06C:PEM routines:PEM_read_bio:no start line"
        // error. i suppose, for even numbers, we could do what PHP\Montgomery.php does, but then what
        // about odd numbers divisible by 3, by 5, etc?
        if (!openssl_public_encrypt($plaintext, $result, $key, OPENSSL_NO_PADDING)) {
            throw new UnexpectedValueException(openssl_error_string());
        }

        $class = $x::class;
        return new $class($result, 256);
    }
}
