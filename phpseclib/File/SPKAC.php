<?php

/**
 * Pure-PHP SPKAC Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode SPKACs.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2025-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\{PrivateKey, PublicKey};
use phpseclib4\Crypt\{PublicKeyLoader, RSA};
use phpseclib4\Exception\{NoKeyLoadedException, UnexpectedValueException, UnsupportedAlgorithmException};
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Types\BitString;
use phpseclib4\File\Common\{Signable, Structure};
use phpseclib4\File\Common\Traits\ASN1Signature;

use function is_string;
use function preg_match;
use function preg_replace;
use function str_repeat;
use function strlen;

/**
 * Pure-PHP SPKAC Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class SPKAC extends Structure implements Signable
{
    use ASN1Signature;

    /**
     * @var Constructed|array<string, mixed>
     */
    protected Constructed|array $constructed = [
        'publicKeyAndChallenge' => [
            'spki' => [
                'algorithm' => ['algorithm' => '0.0'],
                'subjectPublicKey' => "\0",
            ],
            // quoting <https://developer.mozilla.org/en-US/docs/Web/HTML/Element/keygen>,
            // "A challenge string that is submitted along with the public key. Defaults to an empty string if not specified."
            // both Firefox and OpenSSL ("openssl spkac -key private.key") behave this way
            // we could alternatively do this instead if we ignored the specs:
            // random_bytes(8) & str_repeat("\x7F", 8)
            'challenge' => '',
        ],
        'signatureAlgorithm' => [
            'algorithm' => '0.0',
        ],
        'signature' => "\0",
    ];

    /**
     * Binary key flag
     */
    private static bool $binary = false;

    public function __construct(?PublicKey $public = null)
    {
        ASN1::loadOIDs('X509');

        if ($public instanceof PublicKey) {
            $this->setPublicKey($public);
        }
    }

    /**
     * Enable binary output (DER)
     */
    public static function enableBinaryOutput(): void
    {
        self::$binary = true;
    }

    /**
     * Disable binary output (ie. enable PEM)
     */
    public static function disableBinaryOutput(): void
    {
        self::$binary = false;
    }

    public function hasPublicKey(): bool
    {
        return $this->constructed['publicKeyAndChallenge']['spki'] instanceof PublicKey;
    }

    public function setPublicKey(PublicKey $publicKey): void
    {
        $this->constructed['publicKeyAndChallenge']['spki'] = $publicKey;
    }

    public function removePublicKey(): void
    {
        $this->constructed['publicKeyAndChallenge']['spki'] = [
            'algorithm' => ['algorithm' => '0.0'],
            'subjectPublicKey' => "\0",
        ];
    }

    /**
     * @param string|array<string, mixed>|Constructed $spkac
     */
    public static function load(string|array|Constructed $spkac, int $mode = ASN1::FORMAT_AUTO_DETECT): SPKAC
    {
        $new = new self();
        $new->constructed = is_string($spkac) ? self::loadString($spkac, $mode) : $spkac;
        return $new;
    }

    private static function loadString(string $spkac, int $mode): Constructed
    {
        if ($mode !== ASN1::FORMAT_DER) {
            $newspkac = ASN1::extractBER($spkac);
            if ($mode === ASN1::FORMAT_PEM && $spkac == $newspkac) {
                throw new UnexpectedValueException('Unable to decode PEM');
            }
            $spkac = $newspkac;
        }

        // see http://www.w3.org/html/wg/drafts/html/master/forms.html#signedpublickeyandchallenge

        // OpenSSL produces SPKAC's that are preceded by the string SPKAC=
        $temp = preg_replace('#(?:SPKAC=)|[ \r\n\\\]#', '', $spkac);
        $temp = preg_match('#^[a-zA-Z\d/+]*={0,2}$#', $temp) ? Strings::base64_decode($temp) : false;
        if ($temp != false) {
            $spkac = $temp;
        }

        $decoded = ASN1::decodeBER($spkac);

        $rules = [];
        $rules['publicKeyAndChallenge']['spki'] = static function (Constructed &$spkac): void {
            try {
                $spkac = PublicKeyLoader::load($spkac->getEncoded());
                if ($spkac instanceof RSA && $spkac->getLoadedFormat() === 'PKCS8') {
                    $spkac = $spkac->withPadding(RSA::SIGNATURE_PKCS1);
                }
            } catch (NoKeyLoadedException) {
            }
        };

        return ASN1::mapConstructed($decoded, Maps\SignedPublicKeyAndChallenge::MAP, $rules);
    }

    public function setChallenge(string $challenge): void
    {
        $this->constructed['publicKeyAndChallenge']['challenge'] = $challenge & str_repeat("\x7F", strlen($challenge));
    }

    public function getChallenge(): string
    {
        $this->compile();
        return $this->constructed['publicKeyAndChallenge']['challenge']->value;
    }

    /**
     * @param array{binary?: bool, ...} $options
     */
    public function toString(array $options = []): string
    {
        $publicKey = $this->constructed['publicKeyAndChallenge']['spki'] ;
        if ($publicKey instanceof PublicKey) {
            $origKey = $publicKey;
            $this->constructed['publicKeyAndChallenge']['spki']  = new Element($publicKey->toString('PKCS8', ['binary' => true]));
        }

        $spkac = ASN1::encodeDER($this->constructed, Maps\SignedPublicKeyAndChallenge::MAP);
        if (isset($origKey)) {
            $this->constructed['publicKeyAndChallenge']['spki'] = $origKey;
        }

        if ($options['binary'] ?? self::$binary) {
            return $spkac;
        }

        return 'SPKAC=' . Strings::base64_encode($spkac);
    }

    public function getSignableSection(): string
    {
        $this->compile();
        return $this->constructed['publicKeyAndChallenge']->getEncoded();
    }

    public function setSignature(string $signature): void
    {
        $this->constructed['signature'] = new BitString("\0$signature");
    }

    /**
     * Identify signature algorithm from private key
     *
     * @throws UnsupportedAlgorithmException if the algorithm is unsupported
     */
    public function identifySignatureAlgorithm(#[\SensitiveParameter] PrivateKey $key): void
    {
        $algorithm = self::identifySignatureAlgorithmHelper($key);
        $this->constructed['publicKeyAndChallenge']['signature'] = $algorithm;
        $this->constructed['signatureAlgorithm'] = $algorithm;
    }

    public function copySigningX509Attributes(X509 $x509): void
    {
    }

    public function getPublicKey(): PublicKey
    {
        if (!$this->constructed['publicKeyAndChallenge']['spki'] instanceof PublicKey) {
            throw new UnexpectedValueException('Unable to decode spki');
        }

        return $this->constructed['publicKeyAndChallenge']['spki'];
    }

    /**
     * Returns true if the signature is verified, false if it is not correct or on error
     *
     * The behavior of this function is inspired by {@link http://php.net/openssl-verify openssl_verify}.
     */
    public function validateSignature(): bool
    {
        return self::validateSignatureHelper(
            $this->getPublicKey(),
            $this->constructed['signatureAlgorithm']['algorithm'],
            $this->constructed['signature'],
            $this->constructed['publicKeyAndChallenge']->getEncoded()
        );
    }
}
