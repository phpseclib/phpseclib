<?php

/**
 * Common String Functions
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Common\Functions;

use ParagonIE\ConstantTime\{Base64, Base64UrlSafe, Hex};
use phpseclib4\Exception\{
    BadConfigurationException,
    InvalidArgumentException,
    ResourceLimitException,
    UnexpectedValueException,
    UnsupportedValueException
};
use phpseclib4\Math\BigInteger;
use phpseclib4\Math\Common\FiniteField;

use function bindec;
use function chr;
use function count;
use function explode;
use function fmod;
use function function_exists;
use function implode;
use function inflate_add;
use function inflate_get_status;
use function inflate_init;
use function is_array;
use function is_bool;
use function is_float;
use function is_int;
use function is_object;
use function is_string;
use function ltrim;
use function method_exists;
use function ord;
use function pack;
use function preg_match;
use function preg_split;
use function sodium_base642bin;
use function sodium_bin2base64;
use function sodium_bin2hex;
use function sodium_hex2bin;
use function sodium_increment;
use function sprintf;
use function str_pad;
use function str_repeat;
use function str_split;
use function str_starts_with;
use function strlen;
use function strrev;
use function substr;
use function substr_replace;
use function unpack;

/**
 * Common String Functions
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class Strings
{
    /**
     * String Shift
     *
     * Inspired by array_shift
     */
    public static function shift(string &$string, int $index = 1): string
    {
        $substr = substr($string, 0, $index);
        $string = substr($string, $index);
        return $substr;
    }

    /**
     * String Read
     *
     * Does what shift() does without copying the rest of the string: $string is left as it is and $offset is moved
     * past what was read.
     */
    private static function read(string $string, int &$offset, int $length = 1): string
    {
        $substr = substr($string, $offset, $length);
        $offset += strlen($substr);
        return $substr;
    }

    /**
     * String Pop
     *
     * Inspired by array_pop
     */
    public static function pop(string &$string, int $index = 1): string
    {
        $substr = substr($string, -$index);
        $string = substr($string, 0, -$index);
        return $substr;
    }

    /**
     * Parse SSH2-style string
     *
     * Returns either an array or a boolean if $data is malformed.
     *
     * Valid characters for $format are as follows:
     *
     * C = byte
     * b = boolean (true/false)
     * N = uint32
     * Q = uint64
     * s = string
     * i = mpint
     * L = name-list
     *
     * @return ($format is 'N' ? array{int} : ($format is 'CN' ? array{int, int} : list<int|float|bool|string|BigInteger|list<string>>))
     */
    public static function unpackSSH2(string $format, string &$data): array
    {
        $offset = 0;
        try {
            return self::unpackSSH2At($format, $data, $offset);
        } finally {
            $data = substr($data, $offset);
        }
    }

    /**
     * Parse SSH2-style string from an offset
     *
     * Does what unpackSSH2() does without copying the rest of $data for every field: $data is left as it is and
     * $offset is moved past what was parsed.
     *
     * This is only really intended for replies to SSH_FXP_READDIR, which can be much longer than any other SFTP packet
     * and thus risk taking up much more memory.
     *
     * @return ($format is 'N' ? array{int} : ($format is 'CN' ? array{int, int} : list<int|float|bool|string|BigInteger|list<string>>))
     */
    public static function unpackSSH2At(string $format, string $data, int &$offset): array
    {
        $format = self::formatPack($format);
        $result = [];
        for ($i = 0; $i < strlen($format); $i++) {
            switch ($format[$i]) {
                case 'C':
                case 'b':
                    if (strlen($data) - $offset < 1) {
                        throw new UnexpectedValueException('At least one byte needs to be present for successful C / b decodes');
                    }
                    break;
                case 'N':
                case 'i':
                case 's':
                case 'L':
                    if (strlen($data) - $offset < 4) {
                        throw new UnexpectedValueException('At least four byte needs to be present for successful N / i / s / L decodes');
                    }
                    break;
                case 'Q':
                    if (strlen($data) - $offset < 8) {
                        throw new UnexpectedValueException('At least eight byte needs to be present for successful N / i / s / L decodes');
                    }
                    break;
                default:
                    throw new UnsupportedValueException('$format contains an invalid character');
            }
            switch ($format[$i]) {
                case 'C':
                    $result[] = ord(self::read($data, $offset));
                    continue 2;
                case 'b':
                    $result[] = ord(self::read($data, $offset)) !== 0;
                    continue 2;
                case 'N':
                    [, $temp] = unpack('N', self::read($data, $offset, 4));
                    $result[] = $temp;
                    continue 2;
                case 'Q':
                    // in theory we could use pack()'s Q format code BUT, "64-bit format codes are not available for
                    // 32-bit versions" and phpseclib works on 32-bit installs. on 32-bit installs
                    // 64-bit floats can be used to get larger numbers then 32-bit signed ints would allow
                    // for. sure, you're not gonna get the full precision of 64-bit numbers but just because
                    // you need > 32-bit precision doesn't mean you need the full 64-bit precision
                    ['upper' => $upper, 'lower' => $lower] = unpack('Nupper/Nlower', self::read($data, $offset, 8));
                    $temp = $upper ? 4294967296 * $upper : 0;
                    $temp += $lower < 0 ? ($lower & 0x7FFFFFFFF) + 0x80000000 : $lower;
                    $result[] = $temp;
                    continue 2;
            }
            [, $length] = unpack('N', self::read($data, $offset, 4));
            if (strlen($data) - $offset < $length) {
                throw new UnexpectedValueException(
                    "$length bytes needed; " . (strlen($data) - $offset) . ' bytes available'
                );
            }
            $temp = self::read($data, $offset, $length);
            switch ($format[$i]) {
                case 'i':
                    $result[] = new BigInteger($temp, -256);
                    break;
                case 's':
                    $result[] = $temp;
                    break;
                case 'L':
                    $result[] = explode(',', $temp);
            }
        }

        return $result;
    }

    /**
     * Create SSH2-style string
     *
     * @param string|int|float|array<string>|bool|BigInteger|FiniteField\Integer ...$elements
     */
    public static function packSSH2(string $format, string|int|float|array|bool|BigInteger|FiniteField\Integer ...$elements): string
    {
        $format = self::formatPack($format);
        if (strlen($format) !== count($elements)) {
            throw new InvalidArgumentException('There must be as many $element arguments as there are characters in the $format string');
        }
        $result = '';
        for ($i = 0; $i < strlen($format); $i++) {
            $element = $elements[$i];
            switch ($format[$i]) {
                case 'C':
                    if (!is_int($element)) {
                        throw new UnsupportedValueException('Bytes must be represented as an integer between 0 and 255, inclusive.');
                    }
                    $result .= pack('C', $element);
                    break;
                case 'b':
                    if (!is_bool($element)) {
                        throw new UnsupportedValueException('A boolean parameter was expected.');
                    }
                    $result .= $element ? "\1" : "\0";
                    break;
                case 'Q':
                    if (!is_int($element) && !is_float($element)) {
                        throw new UnsupportedValueException('An integer was expected.');
                    }
                    // 4294967296 == 1 << 32
                    $result .= pack('NN', (int) ($element / 4294967296), $element);
                    break;
                case 'N':
                    if (is_float($element)) {
                        $element = (int) $element;
                    }
                    if (!is_int($element)) {
                        throw new UnsupportedValueException('An integer was expected.');
                    }
                    $result .= pack('N', $element);
                    break;
                case 's':
                    if (!is_string($element)) {
                        throw new UnsupportedValueException('A string was expected.');
                    }
                    $result .= pack('Na*', strlen($element), $element);
                    break;
                case 'i':
                    if (!$element instanceof BigInteger && !$element instanceof FiniteField\Integer) {
                        throw new UnsupportedValueException('A phpseclib4\Math\BigInteger or phpseclib4\Math\Common\FiniteField\Integer object was expected.');
                    }
                    $element = $element->toBytes(true);
                    $result .= pack('Na*', strlen($element), $element);
                    break;
                case 'L':
                    if (!is_array($element)) {
                        throw new UnsupportedValueException('An array was expected.');
                    }
                    $element = implode(',', $element);
                    $result .= pack('Na*', strlen($element), $element);
                    break;
                default:
                    throw new UnsupportedValueException('$format contains an invalid character');
            }
        }
        return $result;
    }

    /**
     * Expand a pack string
     *
     * Converts C5 to CCCCC, for example.
     */
    private static function formatPack(string $format): string
    {
        $parts = preg_split('#(\d+)#', $format, -1, PREG_SPLIT_DELIM_CAPTURE);
        $format = '';
        for ($i = 1; $i < count($parts); $i += 2) {
            $format .= substr($parts[$i - 1], 0, -1) . str_repeat($parts[$i - 1][-1], (int) $parts[$i]);
        }
        $format .= $parts[$i - 1];

        return $format;
    }

    /**
     * Convert binary data into bits
     *
     * bin2hex / hex2bin refer to base-256 encoded data as binary, whilst
     * decbin / bindec refer to base-2 encoded data as binary. For the purposes
     * of this function, bin refers to base-256 encoded data whilst bits refers
     * to base-2 encoded data
     */
    public static function bits2bin(string $x): string
    {
        /*
        // the pure-PHP approach is faster than the GMP approach
        if (function_exists('gmp_export')) {
             return strlen($x) ? gmp_export(gmp_init($x, 2)) : gmp_init(0);
        }
        */

        if (preg_match('#[^01]#', $x)) {
            throw new UnexpectedValueException('The only valid characters are 0 and 1');
        }

        $length = strlen($x);
        if (!$length) {
            return '';
        }
        $block_size = PHP_INT_SIZE << 3;
        $pad = $block_size - ($length % $block_size);
        if ($pad !== $block_size) {
            $x = str_repeat('0', $pad) . $x;
        }

        $parts = str_split($x, $block_size);
        $str = '';
        foreach ($parts as $part) {
            $xor = $part[0] == '1' ? PHP_INT_MIN : 0;
            $part[0] = '0';
            $str .= pack(
                PHP_INT_SIZE === 4 ? 'N' : 'J',
                $xor ^ (int) bindec($part)
            );
        }
        return ltrim($str, "\0");
    }

    /**
     * Convert bits to binary data
     */
    public static function bin2bits(string $x, bool $trim = true): string
    {
        /*
        // the pure-PHP approach is slower than the GMP approach BUT
        // i want to the pure-PHP version to be easily unit tested as well
        if (function_exists('gmp_import')) {
            return gmp_strval(gmp_import($x), 2);
        }
        */

        $len = strlen($x);
        $mod = $len % PHP_INT_SIZE;
        if ($mod) {
            $x = str_pad($x, $len + PHP_INT_SIZE - $mod, "\0", STR_PAD_LEFT);
        }

        $bits = '';
        if (PHP_INT_SIZE === 4) {
            $digits = unpack('N*', $x);
            foreach ($digits as $digit) {
                $bits .= sprintf('%032b', $digit);
            }
        } else {
            $digits = unpack('J*', $x);
            foreach ($digits as $digit) {
                $bits .= sprintf('%064b', $digit);
            }
        }

        return $trim ? ltrim($bits, '0') : $bits;
    }

    /**
     * Switch Endianness Bit Order
     */
    public static function switchEndianness(string $x): string
    {
        $r = '';
        for ($i = strlen($x) - 1; $i >= 0; $i--) {
            $b = ord($x[$i]);
            if (PHP_INT_SIZE === 8) {
                // 3 operations
                // from http://graphics.stanford.edu/~seander/bithacks.html#ReverseByteWith64BitsDiv
                $r .= chr((($b * 0x0202020202) & 0x010884422010) % 1023);
            } else {
                // 7 operations
                // from http://graphics.stanford.edu/~seander/bithacks.html#ReverseByteWith32Bits
                $p1 = ($b * 0x0802) & 0x22110;
                $p2 = ($b * 0x8020) & 0x88440;
                $temp = ($p1 | $p2) * 0x10101;
                // @phpstan-ignore function.impossibleType (On 32-bit PHP this product exceeds PHP_INT_MAX and is promoted to float; preserve the byte-reversal fallback.)
                if (is_float($temp)) {
                    $temp = (int) fmod($temp, 0x7FFFFFFF);
                }
                $r .= chr(($temp >> 16) & 0xFF);
            }
        }
        return $r;
    }

    /**
     * Increment the current string
     */
    public static function increment_str(string &$var): void
    {
        if (function_exists('sodium_increment')) {
            $var = strrev($var);
            sodium_increment($var);
            $var = strrev($var);
            return;
        }

        for ($i = 4; $i <= strlen($var); $i += 4) {
            $temp = substr($var, -$i, 4);
            switch ($temp) {
                case "\xFF\xFF\xFF\xFF":
                    $var = substr_replace($var, "\x00\x00\x00\x00", -$i, 4);
                    break;
                case "\x7F\xFF\xFF\xFF":
                    $var = substr_replace($var, "\x80\x00\x00\x00", -$i, 4);
                    return;
                default:
                    $temp = unpack('Nnum', $temp);
                    $var = substr_replace($var, pack('N', $temp['num'] + 1), -$i, 4);
                    return;
            }
        }

        $remainder = strlen($var) % 4;

        if ($remainder === 0) {
            return;
        }

        $temp = unpack('Nnum', str_pad(substr($var, 0, $remainder), 4, "\0", STR_PAD_LEFT));
        $temp = substr(pack('N', $temp['num'] + 1), -$remainder);
        $var = substr_replace($var, $temp, 0, $remainder);
    }

    /**
     * Find whether the type of a variable is string (or could be converted to one)
     *
     * @phpstan-assert-if-true string|\Stringable $var
     */
    public static function is_stringable(mixed $var): bool
    {
        return is_string($var) || (is_object($var) && method_exists($var, '__toString'));
    }

    /**
     * Constant Time Base64-decoding
     *
     * ParagoneIE\ConstantTime doesn't use libsodium if it's available so we'll do so
     * ourselves. see https://github.com/paragonie/constant_time_encoding/issues/39
     */
    public static function base64_decode(string $data): string
    {
        return function_exists('sodium_base642bin') ?
            sodium_base642bin($data, SODIUM_BASE64_VARIANT_ORIGINAL_NO_PADDING, '=') :
            Base64::decode($data);
    }

    /**
     * Constant Time Base64-decoding (URL safe)
     */
    public static function base64url_decode(string $data): string
    {
        return function_exists('sodium_base642bin') ?
            sodium_base642bin($data, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING, '=') :
            Base64UrlSafe::decode($data);
    }

    /**
     * Constant Time Base64-encoding
     */
    public static function base64_encode(string $data): string
    {
        return function_exists('sodium_bin2base64') ?
            sodium_bin2base64($data, SODIUM_BASE64_VARIANT_ORIGINAL) :
            Base64::encode($data);
    }

    /**
     * Constant Time Base64-encoding (URL safe)
     */
    public static function base64url_encode(string $data): string
    {
        return function_exists('sodium_bin2base64') ?
            sodium_bin2base64($data, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING) :
            Base64UrlSafe::encode($data);
    }

    /**
     * Constant Time Hex Decoder
     */
    public static function hex2bin(string $data): string
    {
        return function_exists('sodium_hex2bin') ?
            sodium_hex2bin($data) :
            Hex::decode($data);
    }

    /**
     * Constant Time Hex Encoder
     */
    public static function bin2hex(string $data): string
    {
        return function_exists('sodium_bin2hex') ?
            sodium_bin2hex($data) :
            Hex::encode($data);
    }

    /**
     * Decompresses gzip or zlib compressed data without letting the output get larger than $maxLength bytes
     *
     * Like zlib_decode(), both gzip and zlib compressed data are accepted. gzdecode() and zlib_decode() aren't used
     * because, even with $max_length, they return false both when the limit is exceeded and when the data is corrupt.
     *
     * Returns null if the data can't be decompressed
     */
    public static function decompress(string $data, int $maxLength): ?string
    {
        if (!function_exists('inflate_init')) {
            throw new BadConfigurationException('inflate_init() is not available');
        }
        // inflate_init() emits a warning as well as returning false when it fails. the failure is reported by
        // returning null so the warning is suppressed
        $context = @inflate_init(str_starts_with($data, "\x1f\x8b") ? ZLIB_ENCODING_GZIP : ZLIB_ENCODING_DEFLATE);
        if ($context === false) {
            return null;
        }
        $decompressed = self::inflate($context, $data, $maxLength);
        // inflate_get_status() returns ZLIB_OK if the data ended before the compressed stream did
        return $decompressed !== null && inflate_get_status($context) === ZLIB_STREAM_END ? $decompressed : null;
    }

    /**
     * Decompresses data with an inflate_init() context without letting the output get larger than $maxLength bytes
     *
     * inflate_add() doesn't limit how much it outputs and DEFLATE can compress data by a factor of over 1000 so the
     * data is decompressed a little at a time. The compressed stream needn't end with $data: SSH2 uses one context for
     * all of the packets it receives and decompresses each packet as it's received.
     *
     * There's no function_exists('inflate_add') check because $context can only have come from inflate_init().
     *
     * Returns null if the data can't be decompressed
     */
    public static function inflate(\InflateContext $context, string $data, int $maxLength): ?string
    {
        $decompressed = '';
        for ($i = 0; $i < strlen($data); $i += 64) {
            // inflate_add() emits a warning as well as returning false when the data is corrupt. the failure is
            // reported by returning null so the warning is suppressed
            $temp = @inflate_add($context, substr($data, $i, 64), ZLIB_SYNC_FLUSH);
            if ($temp === false) {
                return null;
            }
            $decompressed .= $temp;
            if (strlen($decompressed) > $maxLength) {
                throw new ResourceLimitException('Decompressed data is too large');
            }
            if (inflate_get_status($context) === ZLIB_STREAM_END) {
                break;
            }
        }
        return $decompressed;
    }
}
