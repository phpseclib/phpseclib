<?php

/**
 * PuTTY Formatted Key Handler
 *
 * See PuTTY's SSHPUBK.C and https://tartarus.org/~simon/putty-snapshots/htmldoc/AppendixC.html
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

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\{AES, Hash};
use phpseclib4\Exception\{
    BadConfigurationException,
    BadDecryptionException,
    PasswordNeededException,
    UnexpectedValueException,
    UnsupportedAlgorithmException,
    UnsupportedValueException
};

/**
 * PuTTY Formatted Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class PuTTY
{
    /**
     * Public Handler
     *
     * @var string
     */
    public const PUBLIC_HANDLER = '';

    protected static array $types = [];

    /**
     * Default comment
     */
    private static string $comment = 'phpseclib-generated-key';

    /**
     * Default version
     */
    private static int $version = 2;

    /**
     * Sets the default comment
     */
    public static function setComment(string $comment): void
    {
        self::$comment = str_replace(["\r", "\n"], '', $comment);
    }

    /**
     * Sets the default version
     */
    public static function setVersion(int $version): void
    {
        self::$version = match ($version) {
            2, 3 => $version,
            default => throw new UnsupportedValueException('Only supported versions are 2 and 3')
        };
    }

    /**
     * Generate a symmetric key for PuTTY v2 keys
     */
    private static function generateV2Key(string $password, int $length): string
    {
        $symkey = '';
        $sequence = 0;
        while (strlen($symkey) < $length) {
            $temp = pack('Na*', $sequence++, $password);
            $symkey .= Strings::hex2bin(sha1($temp));
        }
        return substr($symkey, 0, $length);
    }

    /**
     * Generate a symmetric key for PuTTY v3 keys
     */
    private static function generateV3Key(
        #[\SensitiveParameter] string $password,
        string $flavour,
        int $memory,
        int $passes,
        string $salt
    ): array {
        if (!function_exists('sodium_crypto_pwhash')) {
            throw new BadConfigurationException('sodium_crypto_pwhash needs to exist for Argon2 password hasing');
        }

        $flavour = match ($flavour) {
            'Argon2i' => SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13,
            'Argon2id' => SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13,
            default => throw new UnsupportedAlgorithmException('Only Argon2i and Argon2id are supported')
        };

        $length = 80; // keylen + ivlen + mac_keylen
        $temp = sodium_crypto_pwhash($length, $password, $salt, $passes, $memory << 10, $flavour);

        $symkey = substr($temp, 0, 32);
        $symiv = substr($temp, 32, 16);
        $hashkey = substr($temp, -32);

        return compact('symkey', 'symiv', 'hashkey');
    }

    /**
     * Break a public or private key down into its constituent components
     */
    public static function load(
        #[\SensitiveParameter] string $key,
        #[\SensitiveParameter] ?string $password
    ): array {

        if (str_contains($key, 'BEGIN SSH2 PUBLIC KEY')) {
            $lines = preg_split('#[\r\n]+#', $key);
            switch (true) {
                case $lines[0] != '---- BEGIN SSH2 PUBLIC KEY ----':
                    throw new UnexpectedValueException('Key doesn\'t start with ---- BEGIN SSH2 PUBLIC KEY ----');
                case $lines[count($lines) - 1] != '---- END SSH2 PUBLIC KEY ----':
                    throw new UnexpectedValueException('Key doesn\'t end with ---- END SSH2 PUBLIC KEY ----');
            }
            $lines = array_splice($lines, 1, -1);
            $lines = array_map(fn ($line) => rtrim($line, "\r\n"), $lines);
            $data = $current = '';
            $values = [];
            $in_value = false;
            foreach ($lines as $line) {
                switch (true) {
                    case preg_match('#^(.*?): (.*)#', $line, $match):
                        $in_value = $line[-1] == '\\';
                        $current = strtolower($match[1]);
                        $values[$current] = $in_value ? substr($match[2], 0, -1) : $match[2];
                        break;
                    case $in_value:
                        $in_value = $line[-1] == '\\';
                        $values[$current] .= $in_value ? substr($line, 0, -1) : $line;
                        break;
                    default:
                        $data .= $line;
                }
            }

            $components = ([static::PUBLIC_HANDLER, 'load'])($data) + $values;
            $components['comment'] = str_replace(['\\\\', '\"'], ['\\', '"'], $values['comment']);

            return $components;
        }

        $components = [];

        $key = preg_split('#\r\n|\r|\n#', trim($key));
        if (Strings::shift($key[0], strlen('PuTTY-User-Key-File-')) != 'PuTTY-User-Key-File-') {
            throw new UnexpectedValueException('PuTTY private keys need to begin with "PuTTY-User-Key-File-"');
        }
        $version = (int) Strings::shift($key[0], 3); // should be either "2: " or "3: 0" prior to int casting
        if ($version != 2 && $version != 3) {
            throw new UnsupportedValueException('Only v2 and v3 PuTTY private keys are supported');
        }
        $components['type'] = $type = rtrim($key[0]);
        if (!in_array($type, static::$types)) {
            $error = count(static::$types) == 1 ?
                'Only ' . static::$types[0] . ' keys are supported. ' :
                '';
            throw new UnsupportedAlgorithmException($error . 'This is an unsupported ' . $type . ' key');
        }
        $encryption = trim(preg_replace('#Encryption: (.+)#', '$1', self::offsetGet($key, 1)));
        $components['comment'] = trim(preg_replace('#Comment: (.+)#', '$1', self::offsetGet($key, 2)));

        $publicLength = trim(preg_replace('#Public-Lines: (\d+)#', '$1', self::offsetGet($key, 3)));
        if (!ctype_digit($publicLength)) {
            throw new UnexpectedValueException('Public-Lines is not a number');
        }
        $publicLength = (int) $publicLength;
        $public = Strings::base64_decode(implode('', array_map('trim', array_slice($key, 4, $publicLength))));

        $source = Strings::packSSH2('ssss', $type, $encryption, $components['comment'], $public);

        ['length' => $length] = unpack('Nlength', Strings::shift($public, 4));
        $newtype = Strings::shift($public, $length);
        if ($newtype != $type) {
            throw new UnexpectedValueException('The binary type does not match the human readable type field');
        }

        $components['public'] = $public;

        $hashkey = match ($version) {
            3 => '',
            2 => 'putty-private-key-file-mac-key'
        };

        if ($encryption != 'none' && !isset($password)) {
            throw new PasswordNeededException('Unable to perform decryption without some sort of password');
        }

        $offset = $publicLength + 4;
        switch ($encryption) {
            case 'none':
                break;
            case 'aes256-cbc':
                $crypto = new AES('cbc');
                switch ($version) {
                    case 3:
                        $flavour = trim(preg_replace('#Key-Derivation: (.*)#', '$1', self::offsetGet($key, $offset++)));
                        $memory = trim(preg_replace('#Argon2-Memory: (\d+)#', '$1', self::offsetGet($key, $offset++)));
                        $passes = trim(preg_replace('#Argon2-Passes: (\d+)#', '$1', self::offsetGet($key, $offset++)));
                        $parallelism = trim(preg_replace('#Argon2-Parallelism: (\d+)#', '$1', self::offsetGet($key, $offset++)));
                        $salt = Strings::hex2bin(trim(preg_replace('#Argon2-Salt: ([0-9a-f]+)#', '$1', self::offsetGet($key, $offset++))));

                        if ($parallelism != 1) {
                            throw new UnsupportedValueException('Argon2 parallelism > 1 is not supported by libsodium');
                        }

                        [
                            'symkey' => $symkey,
                            'symiv' => $symiv,
                            'hashkey' => $hashkey
                        ] = self::generateV3Key($password, $flavour, (int) $memory, (int) $passes, $salt);

                        break;
                    case 2:
                        $symkey = self::generateV2Key($password, 32);
                        $symiv = str_repeat("\0", $crypto->getBlockLength() >> 3);
                        $hashkey .= $password;
                }
                break;
            default:
                throw new UnsupportedAlgorithmException('Unsupported PuTTY key encryption: ' . $encryption);
        }

        switch ($version) {
            case 3:
                $hash = new Hash('sha256');
                $hash->setKey($hashkey);
                break;
            case 2:
                $hash = new Hash('sha1');
                $hash->setKey(sha1($hashkey, true));
        }

        $privateLength = trim(preg_replace('#Private-Lines: (\d+)#', '$1', self::offsetGet($key, $offset++)));
        if (!ctype_digit($privateLength)) {
            throw new UnexpectedValueException('Private-Lines is not a number');
        }
        $privateLength = (int) $privateLength;
        $private = Strings::base64_decode(implode('', array_map('trim', array_slice($key, $offset, $privateLength))));

        if ($encryption != 'none') {
            // @phpstan-ignore variable.undefined, variable.undefined (FLOW-005 remains open: unsupported PuTTY encryption can leave the cipher and key unset; see FLOW-005-putty-invalid-encryption-and-version.md.)
            $crypto->setKey($symkey);
            // @phpstan-ignore variable.undefined, variable.undefined (FLOW-005 remains open: unsupported PuTTY encryption can leave the cipher and IV unset; see FLOW-005-putty-invalid-encryption-and-version.md.)
            $crypto->setIV($symiv);
            // @phpstan-ignore variable.undefined (FLOW-005 remains open: unsupported PuTTY encryption can leave the cipher unset; see FLOW-005-putty-invalid-encryption-and-version.md.)
            $crypto->disablePadding();
            // @phpstan-ignore variable.undefined (FLOW-005 remains open: unsupported PuTTY encryption can leave the cipher unset; see FLOW-005-putty-invalid-encryption-and-version.md.)
            $private = $crypto->decrypt($private);
        }

        $source .= Strings::packSSH2('s', $private);

        $hmac = trim(preg_replace('#Private-MAC: (.+)#', '$1', self::offsetGet($key, $offset + $privateLength)));
        $hmac = Strings::hex2bin($hmac);

        // @phpstan-ignore variable.undefined (The validated version is 2 or 3, and both hash-selection arms assign $hash.)
        if (!hash_equals($hash->hash($source), $hmac)) {
            throw new BadDecryptionException('MAC validation failed: either the password is incorrect or the key has been modified');
        }

        $components['private'] = $private;

        return $components;
    }

    /**
     * Returns $key[$offset], throwing an exception if the (possibly truncated) key doesn't have it
     */
    private static function offsetGet(array $key, int $offset): string
    {
        if (!isset($key[$offset])) {
            throw new UnexpectedValueException('The PuTTY private key is truncated');
        }
        return $key[$offset];
    }

    /**
     * Wrap a private key appropriately
     */
    protected static function wrapPrivateKey(
        string $public,
        #[\SensitiveParameter] string $private,
        string $type,
        #[\SensitiveParameter] ?string $password,
        array $options = []
    ): string {
        $encryption = isset($password) ? 'aes256-cbc' : 'none';
        $comment = $options['comment'] ?? self::$comment;
        $version = $options['version'] ?? self::$version;

        $key = "PuTTY-User-Key-File-$version: $type\r\n";
        $key .= "Encryption: $encryption\r\n";
        $key .= "Comment: $comment\r\n";

        $public = Strings::packSSH2('s', $type) . $public;

        $source = Strings::packSSH2('ssss', $type, $encryption, $comment, $public);

        $public = Strings::base64_encode($public);
        $key .= "Public-Lines: " . ((strlen($public) + 63) >> 6) . "\r\n";
        $key .= chunk_split($public, 64);

        if (!isset($password)) {
            $source .= Strings::packSSH2('s', $private);
            switch ($version) {
                case 3:
                    $hash = new Hash('sha256');
                    $hash->setKey('');
                    break;
                case 2:
                    $hash = new Hash('sha1');
                    $hash->setKey(sha1('putty-private-key-file-mac-key', true));
            }
        } else {
            $private .= random_bytes(16 - (strlen($private) & 15));
            $source .= Strings::packSSH2('s', $private);
            $crypto = new AES('cbc');

            switch ($version) {
                case 3:
                    $salt = random_bytes(16);
                    $key .= "Key-Derivation: Argon2id\r\n";
                    $key .= "Argon2-Memory: 8192\r\n";
                    $key .= "Argon2-Passes: 13\r\n";
                    $key .= "Argon2-Parallelism: 1\r\n";
                    $key .= "Argon2-Salt: " . Strings::bin2hex($salt) . "\r\n";
                    [
                        'symkey' => $symkey,
                        'symiv' => $symiv,
                        'hashkey' => $hashkey
                    ] = self::generateV3Key($password, 'Argon2id', 8192, 13, $salt);

                    $hash = new Hash('sha256');
                    $hash->setKey($hashkey);

                    break;
                case 2:
                    $symkey = self::generateV2Key($password, 32);
                    $symiv = str_repeat("\0", $crypto->getBlockLength() >> 3);
                    $hashkey = 'putty-private-key-file-mac-key' . $password;

                    $hash = new Hash('sha1');
                    $hash->setKey(sha1($hashkey, true));
            }

            // @phpstan-ignore variable.undefined (FLOW-005 remains open: unsupported per-call versions can leave the encryption key unset; see FLOW-005-putty-invalid-encryption-and-version.md.)
            $crypto->setKey($symkey);
            // @phpstan-ignore variable.undefined (FLOW-005 remains open: unsupported per-call versions can leave the initialization vector unset; see FLOW-005-putty-invalid-encryption-and-version.md.)
            $crypto->setIV($symiv);
            $crypto->disablePadding();
            $private = $crypto->encrypt($private);
        }

        $private = Strings::base64_encode($private);
        $key .= 'Private-Lines: ' . ((strlen($private) + 63) >> 6) . "\r\n";
        $key .= chunk_split($private, 64);
        // @phpstan-ignore variable.undefined (FLOW-005 remains open: unsupported per-call versions can leave the MAC hash unset; see FLOW-005-putty-invalid-encryption-and-version.md.)
        $key .= 'Private-MAC: ' . Strings::bin2hex($hash->hash($source)) . "\r\n";

        return $key;
    }

    /**
     * Wrap a public key appropriately
     *
     * This is basically the format described in RFC 4716 (https://tools.ietf.org/html/rfc4716)
     */
    protected static function wrapPublicKey(string $key, string $type): string
    {
        $key = pack('Na*a*', strlen($type), $type, $key);
        $key = "---- BEGIN SSH2 PUBLIC KEY ----\r\n" .
               'Comment: "' . str_replace(['\\', '"'], ['\\\\', '\"'], self::$comment) . "\"\r\n" .
               chunk_split(Strings::base64_encode($key), 64) .
               '---- END SSH2 PUBLIC KEY ----';
        return $key;
    }
}
