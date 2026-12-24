<?php

/**
 * PKCS1 Formatted Key Handler
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\Common\Formats\Keys;

use Exception;
use SensitiveParameter;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\{AES, DES, TripleDES};
use phpseclib4\Exception\{
    PasswordNeededException,
    UnsupportedAlgorithmException,
    UnsupportedValueException
};
use phpseclib4\File\ASN1;

use function chunk_split;
use function md5;
use function preg_match;
use function preg_replace;
use function random_bytes;
use function strlen;
use function strtoupper;
use function substr;
use function trim;

/**
 * PKCS1 Formatted Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class PKCS1 extends PKCS
{
    /**
     * Default encryption algorithm
     */
    private static string $defaultEncryptionAlgorithm = 'AES-128-CBC';

    /**
     * Sets the default encryption algorithm
     */
    public static function setEncryptionAlgorithm(string $algo): void
    {
        self::$defaultEncryptionAlgorithm = $algo;
    }

    /**
     * Returns the mode constant corresponding to the mode string
     */
    private static function getEncryptionMode(string $mode): string
    {
        return match ($mode) {
            'CBC', 'ECB', 'CFB', 'OFB', 'CTR' => $mode,
            default => throw new UnsupportedValueException('Unsupported block cipher mode of operation'),
        };
    }

    /**
     * Returns a cipher object corresponding to a string
     */
    private static function getEncryptionObject(string $algo): AES|DES|TripleDES
    {
        $modes = '(CBC|ECB|CFB|OFB|CTR)';
        switch (true) {
            case preg_match("#^AES-(128|192|256)-$modes$#", $algo, $matches):
                $cipher = new AES(self::getEncryptionMode($matches[2]));
                $cipher->setKeyLength((int) $matches[1]);
                return $cipher;
            case preg_match("#^DES-EDE3-$modes$#", $algo, $matches):
                return new TripleDES(self::getEncryptionMode($matches[1]));
            case preg_match("#^DES-$modes$#", $algo, $matches):
                return new DES(self::getEncryptionMode($matches[1]));
            default:
                throw new UnsupportedAlgorithmException($algo . ' is not a supported algorithm');
        }
    }

    /**
     * Generate a symmetric key for PKCS#1 keys
     */
    private static function generateSymmetricKey(
        #[SensitiveParameter] string $password,
        string $iv,
        int $length
    ): string {
        $symkey = '';
        $iv = substr($iv, 0, 8);
        while (strlen($symkey) < $length) {
            $symkey .= md5($symkey . $password . $iv, true);
        }
        return substr($symkey, 0, $length);
    }

    /**
     * Break a public or private key down into its constituent components
     */
    protected static function loadHelper(
        #[SensitiveParameter] string $key,
        #[SensitiveParameter] ?string $password = null
    ): string {
        /* Although PKCS#1 proposes a format that public and private keys can use, encrypting them is
           "outside the scope" of PKCS#1.  PKCS#1 then refers you to PKCS#12 and PKCS#15 if you're wanting to
           protect private keys, however, that's not what OpenSSL* does.  OpenSSL protects private keys by adding
           two new "fields" to the key - DEK-Info and Proc-Type.  These fields are discussed here:

           http://tools.ietf.org/html/rfc1421#section-4.6.1.1
           http://tools.ietf.org/html/rfc1421#section-4.6.1.3

           DES-EDE3-CBC as an algorithm, however, is not discussed anywhere, near as I can tell.
           DES-CBC and DES-EDE are discussed in RFC1423, however, DES-EDE3-CBC isn't, nor is its key derivation
           function.  As is, the definitive authority on this encoding scheme isn't the IETF but rather OpenSSL's
           own implementation.  ie. the implementation *is* the standard and any bugs that may exist in that
           implementation are part of the standard, as well.

           * OpenSSL is the de facto standard.  It's utilized by OpenSSH and other projects */
        // anchored like the Proc-Type / DEK-Info removal below; unanchored, a line with lots of
        // "DEK-Info: "s and no comma took quadratic time on PHP < 7.2 or without PCRE's JIT
        if (preg_match('#^DEK-Info: (.+),(.+)#m', $key, $matches)) {
            if (!isset($password)) {
                throw new PasswordNeededException('Unable to perform decryption without some sort of password');
            }
            $iv = Strings::hex2bin(trim($matches[2]));
            // remove the Proc-Type / DEK-Info sections as they're no longer needed
            $key = preg_replace('#^(?:Proc-Type|DEK-Info): .*#m', '', $key);
            try {
                $ciphertext = ASN1::extractBER($key);
            } catch (Exception $e) {
                $ciphertext = $key;
            }
            $crypto = self::getEncryptionObject($matches[1]);
            $crypto->setKey(self::generateSymmetricKey($password, $iv, $crypto->getKeyLength() >> 3));
            $crypto->setIV($iv);
            $key = $crypto->decrypt($ciphertext);
        } else {
            if (self::$format !== self::MODE_DER) {
                try {
                    $decoded = ASN1::extractBER($key);
                    $key = $decoded;
                } catch (Exception $e) {
                    if (self::$format === self::MODE_PEM) {
                        throw $e;
                    }
                }
            }
        }

        return $key;
    }

    /**
     * Wrap a private key appropriately
     *
     * @param array{encryptionAlgorithm?: string, ...} $options
     */
    protected static function wrapPrivateKey(
        #[SensitiveParameter] string $key,
        string $type,
        #[SensitiveParameter] ?string $password,
        array $options = []
    ): string {
        if (!isset($password)) {
            return "-----BEGIN $type PRIVATE KEY-----\r\n" .
                   chunk_split(Strings::base64_encode($key), 64) .
                   "-----END $type PRIVATE KEY-----";
        }

        $encryptionAlgorithm = $options['encryptionAlgorithm'] ?? self::$defaultEncryptionAlgorithm;

        $cipher = self::getEncryptionObject($encryptionAlgorithm);
        $iv = random_bytes($cipher->getBlockLength() >> 3);
        $cipher->setKey(self::generateSymmetricKey($password, $iv, $cipher->getKeyLength() >> 3));
        $cipher->setIV($iv);
        $iv = strtoupper(Strings::bin2hex($iv));
        return "-----BEGIN $type PRIVATE KEY-----\r\n" .
               "Proc-Type: 4,ENCRYPTED\r\n" .
               "DEK-Info: " . $encryptionAlgorithm . ",$iv\r\n" .
               "\r\n" .
               chunk_split(Strings::base64_encode($cipher->encrypt($key)), 64) .
               "-----END $type PRIVATE KEY-----";
    }

    /**
     * Wrap a public key appropriately
     */
    protected static function wrapPublicKey(string $key, string $type): string
    {
        return "-----BEGIN $type PUBLIC KEY-----\r\n" .
               chunk_split(Strings::base64_encode($key), 64) .
               "-----END $type PUBLIC KEY-----";
    }
}
