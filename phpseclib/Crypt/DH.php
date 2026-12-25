<?php

/**
 * Pure-PHP (EC)DH implementation
 *
 * PHP version 8.1+
 *
 * Here's an example of how to compute a shared secret with this library:
 * <code>
 * <?php
 * include 'vendor/autoload.php';
 *
 * $ourPrivate = \phpseclib4\Crypt\DH::createKey();
 * $secret = DH::computeSecret($ourPrivate, $theirPublic);
 *
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2019-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt;

use phpseclib4\Crypt\Common\AsymmetricKey;
use phpseclib4\Crypt\DH\{Parameters, PrivateKey, PublicKey};
use phpseclib4\Exception\{
    BadConfigurationException,
    BadMethodCallException,
    InvalidArgumentException,
    ResourceLimitException,
    UnexpectedValueException,
    UnsupportedAlgorithmException
};
use phpseclib4\Math\BigInteger;

use function count;
use function function_exists;
use function hash_equals;
use function is_numeric;
use function is_string;
use function openssl_error_string;
use function openssl_pkey_derive;
use function str_repeat;
use function strlen;
use function substr;

/**
 * Pure-PHP (EC)DH implementation
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class DH extends AsymmetricKey
{
    /**
     * Algorithm Name
     *
     * @var string
     */
    public const ALGORITHM = 'DH';

    /**
     * DH prime
     */
    protected BigInteger $prime;

    /**
     * DH Base
     *
     * Prime divisor of p-1
     */
    protected BigInteger $base;

    /**
     * Public Key
     */
    protected BigInteger $publicKey;

    /**
     * Create DH parameters
     *
     * This method is a bit polymorphic. It can take any of the following:
     *  - two BigInteger's (prime and base)
     *  - an integer representing the size of the prime in bits (the base is assumed to be 2)
     *  - a string (eg. diffie-hellman-group14-sha1)
     */
    public static function createParameters(BigInteger|int|string ...$args): Parameters
    {
        $class = new \ReflectionClass(static::class);
        if ($class->isFinal()) {
            throw new BadMethodCallException('createParameters() should not be called from final classes (' . static::class . ')');
        }

        $params = new Parameters();
        if (count($args) === 2 && $args[0] instanceof BigInteger && $args[1] instanceof BigInteger) {
            // this is probably best left disabled. without GMP it can take several seconds for large primes
            // and SSH2 calls this when doing DH group exchange:
            //if (!$args[0]->isPrime()) {
            //    throw new InvalidArgumentException('The first parameter should be a prime number');
            //}
            self::checkPrimeLength($args[0]);
            $params->prime = $args[0];
            $params->base = $args[1];
            return $params;
        } elseif (count($args) === 1 && is_numeric($args[0])) {
            $params->prime = BigInteger::randomPrime((int) $args[0]);
            $params->base = new BigInteger(2);
            return $params;
        } elseif (count($args) !== 1 || !is_string($args[0])) {
            throw new InvalidArgumentException("Valid parameters are either: two BigInteger's (prime and base), a single integer (the length of the prime; base is assumed to be 2) or a string");
        }
        $prime = match ($args[0]) {
            // see http://tools.ietf.org/html/rfc2409#section-6.2 and
            // http://tools.ietf.org/html/rfc2412, appendix E
            'diffie-hellman-group1-sha1' =>
                'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
                '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
                '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
                'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF',
            // see http://tools.ietf.org/html/rfc3526#section-3, 2048-bit MODP Group
            'diffie-hellman-group14-sha1', 'diffie-hellman-group14-sha256' =>
                'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
                '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
                '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
                'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' .
                '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' .
                '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' .
                'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' .
                '3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF',
            // see https://tools.ietf.org/html/rfc3526#section-4, 3072-bit MODP Group
            'diffie-hellman-group15-sha512' =>
                'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
                '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
                '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
                'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' .
                '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' .
                '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' .
                'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' .
                '3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33' .
                'A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' .
                'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864' .
                'D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2' .
                '08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF',
            // see https://tools.ietf.org/html/rfc3526#section-5, 4096-bit MODP Group
            'diffie-hellman-group16-sha512' =>
                'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
                '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
                '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
                'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' .
                '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' .
                '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' .
                'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' .
                '3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33' .
                'A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' .
                'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864' .
                'D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2' .
                '08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7' .
                '88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8' .
                'DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2' .
                '233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9' .
                '93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF',
            // see https://tools.ietf.org/html/rfc3526#section-6, 6144-bit MODP Group
            'diffie-hellman-group17-sha512' =>
                'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
                '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
                '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
                'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' .
                '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' .
                '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' .
                'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' .
                '3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33' .
                'A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' .
                'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864' .
                'D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2' .
                '08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7' .
                '88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8' .
                'DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2' .
                '233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9' .
                '93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026' .
                'C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AE' .
                'B06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B' .
                'DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92EC' .
                'F032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E' .
                '59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA' .
                'CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76' .
                'F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468' .
                '043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DCC4024FFFFFFFFFFFFFFFF',
            // see https://tools.ietf.org/html/rfc3526#section-7, 8192-bit MODP Group
            'diffie-hellman-group18-sha512' =>
                'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
                '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
                '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
                'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' .
                '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' .
                '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' .
                'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' .
                '3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33' .
                'A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' .
                'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864' .
                'D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2' .
                '08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7' .
                '88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8' .
                'DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2' .
                '233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9' .
                '93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026' .
                'C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AE' .
                'B06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B' .
                'DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92EC' .
                'F032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E' .
                '59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA' .
                'CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76' .
                'F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468' .
                '043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E4' .
                '38777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED' .
                '2576F6936BA424663AAB639C5AE4F5683423B4742BF1C978238F16CBE39D652D' .
                'E3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B' .
                '4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A6' .
                '6D2A13F83F44F82DDF310EE074AB6A364597E899A0255DC164F31CC50846851D' .
                'F9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F92' .
                '4009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA' .
                '9E3050E2765694DFC81F56E880B96E7160C980DD98EDD3DFFFFFFFFFFFFFFFFF',
            default => throw new UnsupportedAlgorithmException('Invalid named prime provided')
        };

        $params->prime = new BigInteger($prime, 16);
        $params->base = new BigInteger(2);

        return $params;
    }

    /**
     * Create public / private key pair.
     *
     * The rationale for the second parameter is described in http://tools.ietf.org/html/rfc4419#section-6.2 :
     *
     * "To increase the speed of the key exchange, both client and server may
     *  reduce the size of their private exponents.  It should be at least
     *  twice as long as the key material that is generated from the shared
     *  secret.  For more details, see the paper by van Oorschot and Wiener
     *  [VAN-OORSCHOT]."
     *
     * $length is in bits
     *
     * @param int $length optional
     */
    public static function createKey(Parameters $params, int $length = 0): PrivateKey
    {
        $class = new \ReflectionClass(static::class);
        if ($class->isFinal()) {
            throw new BadMethodCallException('createKey() should not be called from final classes (' . static::class . ')');
        }

        $one = new BigInteger(1);
        if ($length) {
            $max = $one->bitwise_leftShift($length);
            $max = $max->subtract($one);
        } else {
            $max = $params->prime->subtract($one);
        }

        $key = new PrivateKey();
        $key->prime = $params->prime;
        $key->base = $params->base;
        $key->privateKey = BigInteger::randomRange($one, $max);
        $key->publicKey = $key->base->powMod($key->privateKey, $key->prime);
        return $key;
    }

    /**
     * Compute Shared Secret
     */
    public static function computeSecret(
        #[\SensitiveParameter] PrivateKey|EC\PrivateKey $private,
        PublicKey|EC\PublicKey|BigInteger|string $public
    ): BigInteger|string {
        if ($private instanceof EC\PrivateKey) {
            $privateCurve = $private->getCurve();
            switch (true) {
                case $public instanceof EC\PublicKey:
                    if ($privateCurve !== $public->getCurve()) {
                        throw new InvalidArgumentException("The public key curve (" . $public->getCurve() . ") and private key curve ($privateCurve) need to match");
                    }
                    $orig = $public;
                    $public = $public->getEncodedCoordinates();
                    // no break
                case is_string($public):
                    $forcedEngine = EC::getForcedEngine();
                    if ($forcedEngine === 'libsodium' && $privateCurve !== 'Curve25519') {
                        throw new BadConfigurationException('Engine libsodium is forced but can only used with Curve25519 for ECDH');
                    }
                    if (!isset($forcedEngine) || $forcedEngine === 'OpenSSL') {
                        // openssl_pkey_derive() is used because openssl_dh_compute_key() did not support ECDH
                        // until PHP 8.1.0 / OpenSSL 3.0.0
                        if ($forcedEngine === 'OpenSSL' && !function_exists('openssl_pkey_derive')) {
                            throw new BadConfigurationException('Engine OpenSSL is forced but unsupported for ECDH');
                        }
                        if (function_exists('openssl_pkey_derive')) {
                            $privateStr = (string) $private->withPassword();
                            $publicStr = (string) ($orig ?? EC::convertPointToPublicKey($private->getCurve(), $public));
                            $result = openssl_pkey_derive($publicStr, $privateStr);
                            if ($result) {
                                return $result;
                            }
                            if ($forcedEngine === 'OpenSSL') {
                                // i suppose we _could_ try openssl_dh_compute_key() at this point
                                // quoting https://www.php.net/openssl-dh-compute-key "ECDH is only supported as of PHP 8.1.0 and OpenSSL 3.0.0". ie.
                                // PHP_VERSION_ID >= 80100 && OPENSSL_VERSION_NUMBER >= 0x3000000f
                                // but i think that's overkill. if openssl_pkey_derive() doesn't work it seems doubtful to me that openssl_dh_compute_key() would
                                throw new BadConfigurationException('Engine OpenSSL is forced but was unable to perform ECDH because of ' . openssl_error_string());
                            }
                        }
                    }
                    $curveName = $private->getCurve();
                    $isMontgomeryCurve = $curveName === 'Curve25519' || $curveName === 'Curve448';
                    if (!$isMontgomeryCurve) {
                        $public = EC::convertPointToPublicKey($curveName, $public, false);
                    }
                    $point = $private->multiply($public);
                    if ($isMontgomeryCurve) {
                        /*
                        "Both MAY check, without leaking extra information about the value of K,
                         whether K is the all-zero value and abort if so"
                        -- https://datatracker.ietf.org/doc/html/rfc7748#section-6.1 (and #section-6.2)
                        */
                        $size = $curveName === 'Curve25519' ? 32 : 56;
                        // throw exception if hash_equals is false, otherwise, return $point
                        if (hash_equals(str_repeat("\0", $size), $point)) {
                            throw new UnexpectedValueException('All-zero shared secret detected (points order is too small)');
                        }
                        return $point;
                    }
                    // according to https://www.secg.org/sec1-v2.pdf#page=33 only X is returned
                    $secret = substr($point, 1, (strlen($point) - 1) >> 1);
                    return $secret;
                default:
                    throw new InvalidArgumentException('$public needs to be an instance of EC\PublicKey or a string (an encoded coordinate)');
            }
        }

        // at this point $private is an instanceof DH\PrivateKey

        switch (true) {
            case $public instanceof PublicKey:
                if (!$private->prime->equals($public->prime) || !$private->base->equals($public->base)) {
                    throw new InvalidArgumentException('The public and private key do not share the same prime and / or base numbers');
                }
                $public = $public->publicKey;
                break;
            case is_string($public):
                $public = new BigInteger($public, -256);
            // no break
            case $public instanceof BigInteger:
                break;
            default:
                throw new InvalidArgumentException('$public needs to be an instance of DH\PublicKey, a BigInteger or a string');
        }

        // per https://www.rfc-editor.org/rfc/rfc4253#section-8 "the client SHOULD verify that 1 < f < p-1". 0, 1 and
        // p-1 would make the shared secret a value that anyone could work out. OpenSSH does the same check:
        // https://github.com/openssh/openssh-portable/blob/V_9_9_P1/dh.c#L236
        $one = new BigInteger(1);
        if ($public->compare($one) <= 0 || $public->compare($private->prime->subtract($one)) >= 0) {
            throw new UnexpectedValueException('Invalid public DH value');
        }

        return $public->powMod($private->privateKey, $private->prime)->toBytes(true);
    }

    /**
     * OnLoad Handler
     *
     * @param array{
     *     prime: BigInteger,
     *     base: BigInteger,
     *     privateKey?: BigInteger,
     *     publicKey?: BigInteger,
     *     ...
     * } $components
     */
    protected static function onLoad(#[\SensitiveParameter] array $components): Parameters|PrivateKey|PublicKey
    {
        self::checkPrimeLength($components['prime']);

        if (!isset($components['privateKey']) && !isset($components['publicKey'])) {
            $new = new Parameters();
        } elseif (isset($components['privateKey'])) {
            $new = new PrivateKey();
            $new->privateKey = $components['privateKey'];
        } else {
            $new = new PublicKey();
        }

        $new->prime = $components['prime'];
        $new->base = $components['base'];

        if (isset($components['publicKey'])) {
            $new->publicKey = $components['publicKey'];
        }

        return $new;
    }

    /**
     * Checks that the prime isn't excessively large
     *
     * Without this limit, computing a shared secret with a large enough prime can take minutes. OpenSSL uses the same limit:
     *
     * https://github.com/openssl/openssl/blob/openssl-3.4.0/crypto/dh/dh_key.c#L47-L56
     * https://github.com/openssl/openssl/blob/openssl-3.4.0/include/openssl/dh.h#L97-L99
     */
    private static function checkPrimeLength(BigInteger $prime): void
    {
        if ($prime->getLength() > 10000) {
            throw new ResourceLimitException('Primes larger than 10000 bits are not supported');
        }
    }

    /**
     * Determines which hashing function should be used
     */
    public function withHash(string $hash): static
    {
        throw new BadMethodCallException('DH does not use a hash algorithm');
    }

    /**
     * Returns the hash algorithm currently being used
     */
    public function getHash(): Hash
    {
        throw new BadMethodCallException('DH does not use a hash algorithm');
    }

    /**
     * Returns the parameters
     *
     * A public / private key is only returned if the currently loaded "key" contains an x or y
     * value.
     *
     * @see self::getPublicKey()
     */
    public function getParameters(): Parameters
    {
        $type = DH::validatePlugin('Keys', 'PKCS1', 'saveParameters');

        $key = $type::saveParameters($this->prime, $this->base);
        return DH::load($key, 'PKCS1'); // @phpstan-ignore return.type (The fixed PKCS1 parameter encoding reloads as DH\Parameters.)
    }
}
