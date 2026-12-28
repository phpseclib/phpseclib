<?php

/**
 * Pure-PHP FIPS 186-4 compliant implementation of DSA.
 *
 * PHP version 8.1+
 *
 * Here's an example of how to create signatures and verify signatures with this library:
 * <code>
 * <?php
 * include 'vendor/autoload.php';
 *
 * $private = \phpseclib4\Crypt\DSA::createKey();
 * $public = $private->getPublicKey();
 *
 * $plaintext = 'terrafrost';
 *
 * $signature = $private->sign($plaintext);
 *
 * echo $public->verify($plaintext, $signature) ? 'verified' : 'unverified';
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt;

use phpseclib4\Crypt\Common\AsymmetricKey;
use phpseclib4\Crypt\DSA\{Parameters, PrivateKey, PublicKey};
use phpseclib4\Exception\{
    BadConfigurationException,
    BadMethodCallException,
    InvalidArgumentException,
    KeyConstraintException,
    ResourceLimitException
};
use phpseclib4\Math\BigInteger;

use function count;
use function defined;
use function in_array;
use function is_int;
use function openssl_error_string;
use function openssl_pkey_export;
use function openssl_pkey_new;
use function strlen;

/**
 * Pure-PHP FIPS 186-4 compliant implementation of DSA.
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class DSA extends AsymmetricKey
{
    /**
     * Algorithm Name
     *
     * @var string
     */
    public const ALGORITHM = 'DSA';

    /**
     * DSA Prime P
     */
    protected BigInteger $p;

    /**
     * DSA Group Order q
     *
     * Prime divisor of p-1
     */
    protected BigInteger $q;

    /**
     * DSA Group Generator G
     */
    protected BigInteger $g;

    /**
     * DSA public key value y
     */
    protected BigInteger $y;

    /**
     * Signature Format
     */
    protected string $sigFormat;

    /**
     * @see parent::forceEngine()
     */
    protected static ?string $forcedEngine = null;

    /**
     * Signature Format (Short)
     */
    protected string $shortFormat = 'ASN1';

    /**
     * Create DSA parameters
     */
    public static function createParameters(int $L = 2048, int $N = 224): Parameters
    {
        self::initialize_static_variables();

        $class = new \ReflectionClass(static::class);
        if ($class->isFinal()) {
            throw new BadMethodCallException('createParameters() should not be called from final classes (' . static::class . ')');
        }

        switch (true) {
            case $N === 160:
            /*
              in FIPS 186-1 and 186-2 N was fixed at 160 whereas K had an upper bound of 1024.
              RFC 4253 (SSH Transport Layer Protocol) references FIPS 186-2 and as such most
              SSH DSA implementations only support keys with an N of 160.
              puttygen let's you set the size of L (but not the size of N) and uses 2048 as the
              default L value. that's not really compliant with any of the FIPS standards, however,
              for the purposes of maintaining compatibility with puttygen, we'll support it
            */
            //case ($L >= 512 || $L <= 1024) && (($L & 0x3F) == 0) && $N == 160:
            // FIPS 186-3 changed this as follows:
            //case $L == 1024 && $N == 160:
            case $L === 2048 && $N === 224:
            case $L === 2048 && $N === 256:
            case $L === 3072 && $N === 256:
                break;
            default:
                throw new InvalidArgumentException('Invalid values for N and L');
        }

        $two = new BigInteger(2);

        $q = BigInteger::randomPrime($N);
        $divisor = $q->multiply($two);

        do {
            $x = BigInteger::random($L);
            [, $c] = $x->divide($divisor);
            $p = $x->subtract($c->subtract(self::$one));
        } while ($p->getLength() !== $L || !$p->isPrime());

        $p_1 = $p->subtract(self::$one);
        [$e] = $p_1->divide($q);

        // quoting http://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf#page=50 ,
        // "h could be obtained from a random number generator or from a counter that
        //  changes after each use". PuTTY (sshdssg.c) starts h off at 1 and increments
        // it on each loop. wikipedia says "commonly h = 2 is used" so we'll just do that
        $h = clone $two;
        while (true) {
            $g = $h->powMod($e, $p);
            if (!$g->equals(self::$one)) {
                break;
            }
            $h = $h->add(self::$one);
        }

        $dsa = new Parameters();
        $dsa->p = $p;
        $dsa->q = $q;
        $dsa->g = $g;

        return $dsa;
    }

    /**
     * Create public / private key pair.
     *
     * This method is a bit polymorphic. It can take a DSA/Parameters object, L / N as two distinct parameters or
     * no parameters (at which point L and N will be generated with this method)
     *
     * Returns the private key, from which the publickey can be extracted
     */
    public static function createKey(int|Parameters ...$args): PrivateKey
    {
        self::initialize_static_variables();

        if (self::$forcedEngine === 'libsodium') {
            throw new BadConfigurationException('Engine ' . self::$forcedEngine . ' is forced but unsupported for DSA');
        }

        if (self::$forcedEngine === 'OpenSSL' && !defined('OPENSSL_KEYTYPE_DSA')) {
            throw new BadConfigurationException("Engine OpenSSL is forced but unsupported for DSA");
        }

        $class = new \ReflectionClass(static::class);
        if ($class->isFinal()) {
            throw new BadMethodCallException('createKey() should not be called from final classes (' . static::class . ')');
        }

        if (count($args) === 2 && is_int($args[0]) && is_int($args[1])) {
            $params = self::createParameters($args[0], $args[1]);
        } elseif (count($args) === 1 && $args[0] instanceof Parameters) {
            $params = $args[0];
        } elseif (!count($args)) {
            $params = self::createParameters();
        } else {
            throw new InvalidArgumentException('Valid parameters are either two integers (L and N), a single DSA object or no parameters at all.');
        }

        // at this point the only two supported values for self::$forcedEngine are OpenSSL, PHP and null
        // if it's either OpenSSL or null we'll use OpenSSL (if it's available)
        if (self::$forcedEngine !== 'PHP' && defined('OPENSSL_KEYTYPE_DSA')) {
            $config = [];
            if (self::$configFile) {
                $config['config'] = self::$configFile;
            }
            $dsa = openssl_pkey_new($config + [
                'private_key_type' => OPENSSL_KEYTYPE_DSA,
                'dsa' => [
                    'p' => $params->p->toBytes(),
                    'q' => $params->q->toBytes(),
                    'g' => $params->g->toBytes(),
                ],
            ]);
            if ($dsa && openssl_pkey_export($dsa, $privatekeystr, null, $config)) {
                // clear the buffer of error strings stemming from a minimalistic openssl.cnf
                // https://github.com/php/php-src/issues/11054 talks about other errors this'll pick up
                while (openssl_error_string() !== false) {
                }

                $key = DSA::load($privatekeystr)
                    ->withHash($params->hash->getHash())
                    ->withSignatureFormat($params->shortFormat);
                $key->format = null;
                return $key; // @phpstan-ignore return.type (OpenSSL exported private-key data loads as the concrete DSA private key.)
            } elseif (isset(self::$forcedEngine)) {
                throw new BadConfigurationException('Engine OpenSSL is forced but unsupported for DSA');
            }
        }

        $private = new PrivateKey();
        $private->p = $params->p;
        $private->q = $params->q;
        $private->g = $params->g;

        $private->x = BigInteger::randomRange(self::$one, $private->q->subtract(self::$one));
        $private->y = $private->g->powMod($private->x, $private->p);

        return $private
            ->withHash($params->hash->getHash())
            ->withSignatureFormat($params->shortFormat);
    }

    /**
     * OnLoad Handler
     *
     * @param array{
     *     p: BigInteger,
     *     q: BigInteger,
     *     g: BigInteger,
     *     x?: BigInteger,
     *     y?: BigInteger,
     *     ...
     * } $components
     */
    protected static function onLoad(#[\SensitiveParameter] array $components): Parameters|PrivateKey|PublicKey
    {
        // FIPS 186-4 4.1 and 4.5: 1 < g < p, 0 < x < q, and 1 < y < p. Values out of range
        // make the arithmetic fail (p = 0 or q = 0 is a DivisionByZeroError).
        $one = new BigInteger(1);
        $p = $components['p'];
        $q = $components['q'];
        $g = $components['g'];
        if ($p->compare($one) <= 0 || $q->compare($one) <= 0 || $g->compare($one) <= 0 || $g->compare($p) >= 0) {
            throw new KeyConstraintException('DSA parameters are out of range');
        }
        if (isset($components['x']) && ($components['x']->compare(new BigInteger()) <= 0 || $components['x']->compare($q) >= 0)) {
            throw new KeyConstraintException('The DSA private key is out of range');
        }
        if (isset($components['y']) && ($components['y']->compare($one) <= 0 || $components['y']->compare($p) >= 0)) {
            throw new KeyConstraintException('The DSA public key is out of range');
        }
        // OpenSSL limits p to 10000 bits and requires that q be 160, 224 or 256 bits:
        // https://github.com/openssl/openssl/blob/openssl-3.4.0/crypto/dsa/dsa_ossl.c#L371-L381
        // without these limits, verifying a signature with a large enough key can take minutes
        if ($p->getLength() > 10000) {
            throw new ResourceLimitException('Values of p larger than 10000 bits are not supported');
        }
        $qLength = $q->getLength();
        if ($qLength > 256) {
            throw new ResourceLimitException('Values of q larger than 256 bits are not supported');
        }
        // in addition to dsa_ossl.c, the only sizes mentioned FIPS 186-4 section 4.2 are 160, 224 and 256 bits:
        // https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf#page=25
        if (!in_array($qLength, [160, 224, 256], true)) {
            throw new KeyConstraintException('q must be 160, 224 or 256 bits');
        }

        if (!isset($components['x']) && !isset($components['y'])) {
            $new = new Parameters();
        } elseif (isset($components['x'])) {
            $new = new PrivateKey();
            $new->x = $components['x'];
        } else {
            $new = new PublicKey();
        }

        $new->p = $p;
        $new->q = $q;
        $new->g = $g;

        if (isset($components['y'])) {
            $new->y = $components['y'];
        }

        return $new;
    }

    /**
     * Bit String to Integer
     */
    protected function bits2int(string $in): BigInteger
    {
        $v = new BigInteger($in, 256);
        $vlen = strlen($in) << 3;
        $qlen = $this->q->getLength();
        if ($vlen > $qlen) {
            return $v->bitwise_rightShift($vlen - $qlen);
        }
        return $v;
    }

    /**
     * PublicKey and PrivateKey objects can only be created from abstract RSA class
     */
    protected function __construct()
    {
        $this->sigFormat = self::validatePlugin('Signature', 'ASN1');

        parent::__construct();
    }

    /**
     * Returns the key size
     *
     * More specifically, this L (the length of DSA Prime P) and N (the length of DSA Group Order q)
     *
     * @return array{L: int, N: int}
     */
    public function getLength(): array
    {
        return ['L' => $this->p->getLength(), 'N' => $this->q->getLength()];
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
        $type = self::validatePlugin('Keys', 'PKCS1', 'saveParameters');

        $key = $type::saveParameters($this->p, $this->q, $this->g);
        return DSA::load($key, 'PKCS1') // @phpstan-ignore return.type (The fixed PKCS1 parameter encoding reloads as DSA\Parameters.)
            ->withHash($this->hash->getHash())
            ->withSignatureFormat($this->shortFormat);
    }

    /**
     * Determines the signature padding mode
     *
     * Valid values are: ASN1, SSH2, Raw
     */
    public function withSignatureFormat(string $format): static
    {
        $new = clone $this;
        $new->shortFormat = $format;
        $new->sigFormat = self::validatePlugin('Signature', $format);
        return $new;
    }

    /**
     * Returns the signature format currently being used
     *
     */
    public function getSignatureFormat(): string
    {
        return $this->shortFormat;
    }
}
