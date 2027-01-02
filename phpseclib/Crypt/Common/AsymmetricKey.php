<?php

/**
 * Base Class for all asymmetric key ciphers
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\Common;

use phpseclib4\Crypt\Hash;
use phpseclib4\Exception\{
    BadConfigurationException,
    InvalidStateException,
    NoKeyLoadedException,
    PasswordNeededException ,
    UnsupportedValueException
};
use phpseclib4\Math\BigInteger;

use function class_exists;
use function defined;
use function in_array;
use function method_exists;
use function strrpos;
use function strtolower;
use function substr;

/**
 * Base Class for all asymmetric cipher classes
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class AsymmetricKey implements \Stringable
{
    /**
     * Precomputed Zero
     */
    protected static BigInteger $zero;

    /**
     * Precomputed One
     */
    protected static BigInteger $one;

    /**
     * Format of the loaded key
     */
    protected ?string $format = null;

    /**
     * Hash function
     */
    protected Hash $hash;

    /**
     * Supported plugins (lower case)
     *
     * @var array<string, array<string, array<string, class-string>>>
     * @see self::initialize_static_variables()
     */
    private static array $plugins = [];

    /**
     * Built-in plugins
     *
     * Only these are loaded from the Formats directories, so other PHP files in those directories are ignored. They're
     * in the order that load() tries them in.
     */
    private const BUILTIN_PLUGINS = [
        'DH' => [
            'Keys' => ['PKCS1', 'PKCS8'],
        ],
        'DSA' => [
            'Keys' => ['OpenSSH', 'PKCS1', 'PKCS8', 'PuTTY', 'Raw', 'XML'],
            'Signature' => ['ASN1', 'Raw', 'SSH2'],
        ],
        'EC' => [
            'Keys' => ['JWK', 'MontgomeryPrivate', 'MontgomeryPublic', 'OpenSSH', 'PKCS1', 'PKCS8', 'PuTTY', 'XML', 'libsodium'],
            'Signature' => ['ASN1', 'IEEE', 'Raw', 'SSH2'],
        ],
        'RSA' => [
            'Keys' => ['JWK', 'MSBLOB', 'OpenSSH', 'PKCS1', 'PKCS8', 'PSS', 'PuTTY', 'Raw', 'XML'],
        ],
    ];

    /**
     * @var array<string, list<class-string>>
     * @see self::initialize_static_variables()
     */
    private static array $invisiblePlugins = [];

    /**
     * Key Comment
     */
    private ?string $comment = null;

    /**
     * OpenSSL configuration file name.
     *
     * @see self::createKey()
     */
    protected static ?string $configFile = null;

    /**
     * Algorithm Name
     *
     * This really shouldn't be needed. The child classes that extend AsymmetricKey define it so
     * there's no need for this class to do so, however, if this class doesn't define it then phpstan
     * will complain
     *
     * @see self::load()
     */
    public const ALGORITHM = '';
    protected static ?string $forcedEngine = null;

    /**
     * @param array<string, mixed> $options
     */
    abstract public function toString(string $type, array $options = []): string;
    /**
     * @param array<string, mixed> $components
     */
    abstract protected static function onLoad(#[\SensitiveParameter] array $components): self;

    protected function __construct()
    {
        self::initialize_static_variables();

        $this->hash = new Hash('sha256');
    }

    protected static function initialize_static_variables(): void
    {
        if (!isset(self::$zero)) {
            self::$zero = new BigInteger(0);
            self::$one = new BigInteger(1);
        }

        self::$configFile ??= __DIR__ . '/../../openssl.cnf';

        self::loadPlugins('Keys');
        if (static::ALGORITHM != 'RSA' && static::ALGORITHM != 'DH' && static::ALGORITHM != 'MLDSA') {
            self::loadPlugins('Signature');
        }
    }

    /**
     * Load the key
     *
     * @param string|array<string|BigInteger|array<int, BigInteger>> $key
     */
    public static function load(
        #[\SensitiveParameter] string|array $key,
        #[\SensitiveParameter] ?string $password = null
    ): static {
        self::initialize_static_variables();

        $class = new \ReflectionClass(static::class);
        if ($class->isFinal()) {
            throw new InvalidStateException('load() should not be called from final classes (' . static::class . ')');
        }

        foreach (self::$plugins[static::ALGORITHM]['Keys'] as $format) {
            if (isset(self::$invisiblePlugins[static::ALGORITHM]) && in_array($format, self::$invisiblePlugins[static::ALGORITHM])) {
                continue;
            }
            try {
                $components = $format::load($key, $password);
                break;
            } catch (PasswordNeededException $e) {
                throw $e;
            } catch (\Throwable) {
            }
        }

        if (!isset($components)) {
            throw new NoKeyLoadedException('Unable to read key');
        }

        // @phpstan-ignore variable.undefined ($format is the loop variable of the successful load iteration; the !isset($components) throw above is only passed after that iteration ran.)
        $components['format'] = $format;
        $components['secret'] ??= '';
        $comment = $components['comment'] ?? null;
        try {
            $new = static::onLoad($components);
        } catch (\Throwable $e) {
            throw new NoKeyLoadedException('Unable to read key', previous: $e);
        }
        if (!$new instanceof static) {
            throw new NoKeyLoadedException('The key that was loaded was not an instance of ' . static::class);
        }
        // @phpstan-ignore variable.undefined ($format is the loop variable of the successful load iteration; the !isset($components) throw above is only passed after that iteration ran.)
        $new->format = $format;
        $new->comment = $comment;
        return $new instanceof PrivateKey ?
            $new->withPassword($password) :
            $new;
    }

    /**
     * @param string|array<string|BigInteger|array<int, BigInteger>> $key
     */
    public static function loadPrivateKey(
        #[\SensitiveParameter] string|array $key,
        #[\SensitiveParameter] ?string $password = null
    ): PrivateKey {
        $key = self::load($key, $password);
        if (!$key instanceof PrivateKey) {
            throw new NoKeyLoadedException('The key that was loaded was not a private key');
        }
        return $key;
    }

    /**
     * @param string|array<string|BigInteger|array<int, BigInteger>> $key
     */
    public static function loadPublicKey(string|array $key): PublicKey
    {
        try {
            $key = self::load($key);
        } catch (PasswordNeededException) {
            $key = null;
        }
        if (!$key instanceof PublicKey) {
            throw new NoKeyLoadedException('The key that was loaded was not a public key');
        }
        return $key;
    }

    public static function loadParameters(string $key): static
    {
        try {
            $key = self::load($key);
        } catch (PasswordNeededException) {
            $key = null;
        }
        if (!isset($key) || $key instanceof PublicKey || $key instanceof PrivateKey) {
            throw new NoKeyLoadedException('The key that was loaded was not a parameter');
        }
        return $key;
    }

    /**
     * Load the key, assuming a specific format
     *
     * @param string|array<string|BigInteger|array<int, BigInteger>> $key
     */
    public static function loadFormat(
        string $type,
        #[\SensitiveParameter] string|array $key,
        #[\SensitiveParameter] ?string $password = null
    ): static {
        self::initialize_static_variables();

        $components = false;
        $format = strtolower($type);
        if (isset(self::$plugins[static::ALGORITHM]['Keys'][$format])) {
            $format = self::$plugins[static::ALGORITHM]['Keys'][$format];
            $components = $format::load($key, $password);
        }

        if ($components === false) {
            throw new NoKeyLoadedException('Unable to read key');
        }

        $components['format'] = $format;
        $components['secret'] ??= '';

        $new = static::onLoad($components);
        if (!$new instanceof static) {
            throw new NoKeyLoadedException('The key that was loaded was not an instance of ' . static::class);
        }
        $new->format = $format;
        $new->comment = $components['comment'] ?? null;
        return $new instanceof PrivateKey ?
            $new->withPassword($password) :
            $new;
    }

    /**
     * Loads a private key
     *
     * @param string|array<string|BigInteger|array<int, BigInteger>> $key
     */
    public static function loadPrivateKeyFormat(
        string $type,
        #[\SensitiveParameter] string|array $key,
        #[\SensitiveParameter] ?string $password = null
    ): PrivateKey {
        $key = self::loadFormat($type, $key, $password);
        if (!$key instanceof PrivateKey) {
            throw new NoKeyLoadedException('The key that was loaded was not a private key');
        }
        return $key;
    }

    /**
     * Loads a public key
     */
    public static function loadPublicKeyFormat(string $type, string $key): PublicKey
    {
        $key = self::loadFormat($type, $key);
        if (!$key instanceof PublicKey) {
            throw new NoKeyLoadedException('The key that was loaded was not a public key');
        }
        return $key;
    }

    /**
     * Loads parameters
     */
    public static function loadParametersFormat(string $type, string $key): static
    {
        $key = self::loadFormat($type, $key);
        if ($key instanceof PrivateKey || $key instanceof PublicKey) {
            throw new NoKeyLoadedException('The key that was loaded was not a parameter');
        }
        return $key;
    }

    protected static function validatePlugin(string $format, string $type, ?string $method = null): string
    {
        $type = strtolower($type);
        if (!isset(self::$plugins[static::ALGORITHM][$format][$type])) {
            throw new UnsupportedValueException("$type is not a supported format");
        }
        $type = self::$plugins[static::ALGORITHM][$format][$type];
        if (isset($method) && !method_exists($type, $method)) {
            throw new UnsupportedValueException("$type does not implement $method");
        }

        return $type;
    }

    private static function loadPlugins(string $format): void
    {
        if (!isset(self::$plugins[static::ALGORITHM][$format])) {
            self::$plugins[static::ALGORITHM][$format] = [];
            // the parent of __NAMESPACE__, ie. phpseclib4\Crypt\
            $namespace = substr(__NAMESPACE__, 0, strrpos(__NAMESPACE__, '\\') + 1);
            foreach (self::BUILTIN_PLUGINS[static::ALGORITHM][$format] as $name) {
                $type = $namespace . static::ALGORITHM . '\\Formats\\' . $format . '\\' . $name;
                self::$plugins[static::ALGORITHM][$format][strtolower($name)] = $type;
                if (defined($type . '::IS_INVISIBLE')) {
                    self::$invisiblePlugins[static::ALGORITHM][] = $type;
                }
            }
        }
    }

    /**
     * Returns a list of supported formats.
     *
     * @return array<string, class-string>
     */
    public static function getSupportedKeyFormats(): array
    {
        self::initialize_static_variables();

        return self::$plugins[static::ALGORITHM]['Keys'];
    }

    /**
     * Sets the OpenSSL config file path
     *
     * Set to the empty string to use the default config file
     */
    public static function setOpenSSLConfigPath(string $path): void
    {
        self::$configFile = $path;
    }

    /**
     * Add a fileformat plugin
     *
     * The plugin needs to either already be loaded or be auto-loadable.
     * Loading a plugin whose shortname overwrite an existing shortname will overwrite the old plugin.
     *
     * @see self::load()
     */
    public static function addFileFormat(string $fullname): void
    {
        self::initialize_static_variables();

        if (class_exists($fullname)) {
            $meta = new \ReflectionClass($fullname);
            $shortname = $meta->getShortName();
            self::$plugins[static::ALGORITHM]['Keys'][strtolower($shortname)] = $fullname;
            if ($meta->hasConstant('IS_INVISIBLE')) {
                self::$invisiblePlugins[static::ALGORITHM][] = $fullname;
            }
        }
    }

    /**
     * Returns the format of the loaded key.
     *
     * If the key that was loaded wasn't in a valid or if the key was auto-generated
     * with RSA::createKey() then this will throw an exception.
     *
     * @see self::load()
     */
    public function getLoadedFormat(): string
    {
        if (empty($this->format)) {
            throw new NoKeyLoadedException('This key was created with createKey - it was not loaded with load. Therefore there is no "loaded format"');
        }

        $meta = new \ReflectionClass($this->format);
        return $meta->getShortName();
    }

    /**
     * Returns the key's comment
     *
     * Not all key formats support comments. If you want to set a comment use toString()
     */
    public function getComment(): ?string
    {
        return $this->comment;
    }

    /**
     * Force engine (useful for unit testing)
     */
    public static function forceEngine(?string $engine = null): void
    {
        if (!isset($engine)) {
            static::$forcedEngine = null;
            return;
        }
        if (!in_array($engine, ['PHP', 'OpenSSL', 'libsodium'], true)) {
            throw new BadConfigurationException('Valid engines are null, PHP, OpenSSL or libsodium');
        }
        static::$forcedEngine = $engine;
    }

    public static function getForcedEngine(): ?string
    {
        return static::$forcedEngine;
    }

    /**
     * __toString() magic method
     */
    public function __toString(): string
    {
        return $this->toString('PKCS8');
    }

    /**
     * __debugInfo() magic method
     *
     * @return array{value: string}
     */
    public function __debugInfo(): array
    {
        return ['value' => "$this"];
    }

    /**
     * Determines which hashing function should be used
     */
    public function withHash(string $hash): static
    {
        $new = clone $this;

        $new->hash = new Hash($hash);

        return $new;
    }

    /**
     * Returns the hash algorithm currently being used
     */
    public function getHash(): Hash
    {
        return clone $this->hash;
    }

    /**
     * Makes a nonce have a fixed bit length
     *
     * Exponentiation and scalar multiplication loop over each bit of the nonce so if it has leading zeros then
     * they'll finish faster. Over enough signatures that's enough to recover the private key. Adding the order (once or
     * twice) doesn't change the result but does make it so that the bit length is always the same.
     *
     * @link https://eprint.iacr.org/2011/232 Remote Timing Attacks are Still Practical
     */
    protected static function padNonce(#[\SensitiveParameter] BigInteger $k, BigInteger $order): BigInteger
    {
        $once = $k->add($order);
        $twice = $once->add($order);
        return $once->getLength() > $order->getLength() ? $once : $twice;
    }

    /**
     * Computes the modular inverse of a nonce
     *
     * How long modInverse() takes depends on the number being inverted so a random multiple of the nonce is inverted, instead
     *
     * @link https://en.wikipedia.org/wiki/Blinding_(cryptography)
     */
    protected static function invertNonce(#[\SensitiveParameter] BigInteger $k, BigInteger $order): BigInteger
    {
        $one = new BigInteger(1);
        $blind = BigInteger::randomRange($one, $order->subtract($one));
        [, $blinded] = $k->multiply($blind)->divide($order);
        [, $kinv] = $blinded->modInverse($order)->multiply($blind)->divide($order);
        return $kinv;
    }
}
