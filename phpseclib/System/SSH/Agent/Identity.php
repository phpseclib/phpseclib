<?php

/**
 * Pure-PHP ssh-agent client.
 *
 * {@internal See http://api.libssh.org/rfc/PROTOCOL.agent}
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2014-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\System\SSH\Agent;

use SensitiveParameter;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\{PrivateKey, PublicKey};
use phpseclib4\Crypt\{DSA, EC, RSA};
use phpseclib4\Crypt\DSA\Formats\Signature\ASN1 as DSAASN1Signature;
use phpseclib4\Crypt\DSA\Formats\Signature\SSH2 as DSASSH2Signature;
use phpseclib4\Crypt\EC\Formats\Signature\ASN1 as ECASN1Signature;
use phpseclib4\Crypt\EC\Formats\Signature\SSH2 as ECSSH2Signature;
use phpseclib4\Exception\{
    BadMethodCallException,
    ConnectionClosedException,
    UnexpectedValueException,
    UnsupportedAlgorithmException
};
use phpseclib4\File\Common\Signable;
use phpseclib4\File\CSR;
use phpseclib4\System\SSH\Agent;
use phpseclib4\System\SSH\Common\Traits\ReadBytes;

use function current;
use function fwrite;
use function is_array;
use function strlen;
use function strtolower;
use function unpack;

/**
 * Pure-PHP ssh-agent client identity object
 *
 * Instantiation should only be performed by Agent class.
 * This could be thought of as implementing an interface that phpseclib4\Crypt\RSA
 * implements. ie. maybe a Net_SSH_Auth_PublicKey interface or something.
 * The methods in this interface would be getPublicKey and sign since those are the
 * methods phpseclib looks for to perform public key authentication.
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class Identity implements PrivateKey
{
    use ReadBytes;

    // Signature Flags
    // See https://tools.ietf.org/html/draft-miller-ssh-agent-00#section-5.3
    public const SSH_AGENT_RSA2_256 = 2;
    public const SSH_AGENT_RSA2_512 = 4;

    /**
     * Key Object
     *
     * @see self::getPublicKey()
     */
    private PublicKey $key;

    /**
     * Key Blob
     *
     * @see self::sign()
     */
    private string $key_blob;

    /**
     * Socket Resource
     *
     * @var resource
     * @see self::sign()
     */
    private $fsock;

    /**
     * Signature flags
     *
     * @see self::sign()
     * @see self::setHash()
     */
    private int $flags = 0;

    /**
     * Comment
     */
    private ?string $comment = null;

    /**
     * Curve Aliases
     *
     * @var array<string, string>
     */
    private static array $curveAliases = [
        'secp256r1' => 'nistp256',
        'secp384r1' => 'nistp384',
        'secp521r1' => 'nistp521',
        'Ed25519' => 'Ed25519',
    ];

    /**
     * Default Constructor.
     *
     * @param resource $fsock
     */
    public function __construct($fsock)
    {
        $this->fsock = $fsock;
    }

    /**
     * Set Public Key
     *
     * Called by Agent::requestIdentities()
     */
    public function withPublicKey(PublicKey $key): Identity
    {
        if ($key instanceof EC) {
            if (is_array($key->getCurve()) || !isset(self::$curveAliases[$key->getCurve()])) {
                throw new UnsupportedAlgorithmException('The only supported curves are nistp256, nistp384, nistp512 and Ed25519');
            }
        }

        // the hash and padding of $this->key are what Signables use to identify the signature algorithm so they
        // need to match what ssh-agent will actually do
        $new = clone $this;
        $new->flags = 0;
        $new->key = match (true) {
            $key instanceof RSA => $key->withPadding(RSA::SIGNATURE_PKCS1)->withHash('sha1'),
            $key instanceof EC => $key->withHash(self::getECHash($key)),
            $key instanceof DSA => $key->withHash('sha1'),
            default => $key
        };
        return $new;
    }

    /**
     * Returns the hash ssh-agent uses for a given curve
     */
    private static function getECHash(EC $key): string
    {
        return match ($key->getCurve()) {
            'secp256r1' => 'sha256',
            'secp384r1' => 'sha384',
            default => 'sha512' // eg. secp512r1 or Ed25519
        };
    }

    /**
     * Set Public Key
     *
     * Called by Agent::requestIdentities(). The key blob could be extracted from $this->key
     * but this saves a small amount of computation.
     */
    public function withPublicKeyBlob(string $key_blob): Identity
    {
        $new = clone $this;
        $new->key_blob = $key_blob;
        return $new;
    }

    /**
     * Get Public Key
     *
     * Wrapper for $this->key->getPublicKey()
     */
    public function getPublicKey(): PublicKey
    {
        return $this->key;
    }

    /**
     * Sets the hash
     *
     */
    public function withHash(string $hash): Identity
    {
        $new = clone $this;

        $hash = strtolower($hash);

        if ($this->key instanceof RSA) {
            $new->flags = match ($hash) {
                'sha1' => 0,
                'sha256' => self::SSH_AGENT_RSA2_256,
                'sha512' => self::SSH_AGENT_RSA2_512,
                default => throw new UnsupportedAlgorithmException('The only supported hashes for RSA are sha1, sha256 and sha512')
            };
            $new->key = $this->key->withHash($hash);
        }
        if ($this->key instanceof EC) {
            $expectedHash = self::getECHash($this->key);
            if ($hash != $expectedHash) {
                throw new UnsupportedAlgorithmException('The only supported hash for ' . self::$curveAliases[$this->key->getCurve()] . ' is ' . $expectedHash);
            }
        }
        if ($this->key instanceof DSA) {
            if ($hash !== 'sha1') {
                throw new UnsupportedAlgorithmException('The only supported hash for DSA is sha1');
            }
        }
        return $new;
    }

    /**
     * Sets the padding
     *
     * Only PKCS1 padding is supported
     *
     */
    public function withPadding(int $padding): Identity
    {
        if (!$this->key instanceof RSA) {
            throw new UnsupportedAlgorithmException('Only RSA keys support padding');
        }
        if ($padding !== RSA::SIGNATURE_PKCS1) {
            throw new UnsupportedAlgorithmException('ssh-agent can only create PKCS1 signatures');
        }
        return $this;
    }

    /**
     * Determines the signature padding mode
     *
     * Valid values are: ASN1, SSH2, Raw
     *
     */
    public function withSignatureFormat(string $format): Identity
    {
        if ($this->key instanceof RSA) {
            throw new UnsupportedAlgorithmException('Only DSA and EC keys support signature format setting');
        }
        if ($format !== 'SSH2') {
            throw new UnsupportedAlgorithmException('Only SSH2-formatted signatures are currently supported');
        }

        return $this;
    }

    /**
     * Returns the curve
     *
     * Returns a string if it's a named curve, an array if not
     *
     * @return string|array{specifiedCurve: array<string, mixed>}
     */
    public function getCurve(): string|array
    {
        if (!$this->key instanceof EC) {
            throw new UnsupportedAlgorithmException('Only EC keys have curves');
        }

        return $this->key->getCurve();
    }

    /**
     * Create a signature
     *
     * See "2.6.2 Protocol 2 private key signature request"
     */
    public function sign(string|Signable $source): string
    {
        if ($source instanceof Signable) {
            if ($source instanceof CSR && !$source->hasPublicKey()) {
                $source->setPublicKey($this->getPublicKey());
            }
            $source->identifySignatureAlgorithm($this);
            $message = $source->getSignableSection();
        } else {
            $message = $source;
        }

        // the last parameter (currently 0) is for flags and ssh-agent only defines one flag (for ssh-dss): SSH_AGENT_OLD_SIGNATURE
        $packet = Strings::packSSH2(
            'CssN',
            Agent::SSH_AGENTC_SIGN_REQUEST,
            $this->key_blob,
            $message,
            $this->flags
        );
        $packet = Strings::packSSH2('s', $packet);
        if (strlen($packet) != fwrite($this->fsock, $packet)) {
            throw new ConnectionClosedException('Connection closed during signing');
        }

        $length = current(unpack('N', $this->readBytes(4)));
        $packet = $this->readBytes($length);

        [$type, $signature_blob] = Strings::unpackSSH2('Cs', $packet);
        if ($type != Agent::SSH_AGENT_SIGN_RESPONSE) {
            throw new UnexpectedValueException('Unable to retrieve signature');
        }

        if ($this->key instanceof RSA) {
            [$type, $signature_blob] = Strings::unpackSSH2('ss', $signature_blob);
            unset($type);
        }

        if ($source instanceof Signable) {
            // ssh-agent returns SSH2 formatted signatures whereas X.509 / CMS / etc use the same formats that
            // openssl does
            $signature_blob = match (true) {
                $this->key instanceof RSA => $signature_blob,
                $this->key instanceof DSA => DSAASN1Signature::save(...DSASSH2Signature::load($signature_blob)),
                $this->key instanceof EC && $this->key->getCurve() === 'Ed25519' => self::getEd25519Signature($signature_blob),
                default => ECASN1Signature::save(...ECSSH2Signature::load($signature_blob))
            };
            $source->setSignature($signature_blob);
        }

        return $signature_blob;
    }

    /**
     * Extracts an Ed25519 signature from an SSH2 formatted signature
     */
    private static function getEd25519Signature(string $sig): string
    {
        [$type, $blob] = Strings::unpackSSH2('ss', $sig);
        if ($type != 'ssh-ed25519' || strlen($blob) !== 64) {
            throw new UnexpectedValueException('Expected a 64 byte ssh-ed25519 signature');
        }
        return $blob;
    }

    /**
     * Returns the private key
     */
    public function toString(string $type, array $options = []): string
    {
        throw new BadMethodCallException('ssh-agent does not provide a mechanism to get the private key');
    }

    /**
     * Sets the password
     */
    public function withPassword(#[SensitiveParameter] ?string $password = null): PrivateKey
    {
        throw new BadMethodCallException('ssh-agent does not provide a mechanism to get the private key');
    }

    public function withoutPassword(): PrivateKey
    {
        throw new BadMethodCallException('ssh-agent does not provide a mechanism to get the private key');
    }
    /**
     * Sets the comment
     *
     * @return Identity
     */
    public function withComment(?string $comment = null): PrivateKey
    {
        $new = clone $this;
        $new->comment = $comment;
        return $new;
    }

    /**
     * Returns the comment
     */
    public function getComment(): ?string
    {
        return $this->comment;
    }
}
