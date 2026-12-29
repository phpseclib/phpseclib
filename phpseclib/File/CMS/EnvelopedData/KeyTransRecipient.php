<?php

/**
 * Pure-PHP CMS / KeyTransRecipient Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode CMS / EnvelopedData / KeyTransRecipient files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\CMS\EnvelopedData;

use phpseclib4\Common\Functions\Arrays;
use phpseclib4\Crypt\RSA;
use phpseclib4\Exception\UnsupportedAlgorithmException;
use phpseclib4\File\ASN1\{Constructed, Maps};
use phpseclib4\File\{ASN1, X509};

use function preg_replace;

class KeyTransRecipient extends Recipient implements DerivableKey, SearchableKey
{
    protected static function loadString(string $encoded): Constructed
    {
        $decoded = ASN1::decodeBER($encoded);
        $rules = [];
        $rules['keyEncryptionAlgorithm'] = self::mapInAlgoParams(...);
        return ASN1::mapConstructed($decoded, Maps\KeyTransRecipientInfo::MAP, $rules);
    }

    public static function mapInAlgoParams(Constructed $algorithm): void
    {
        if (!isset($algorithm['parameters'])) {
            return;
        }
        $temp = ASN1::decodeBER($algorithm['parameters']->getEncoded());
        $rules = [];
        switch ($algorithm['algorithm']) {
            case 'id-RSAES-OAEP':
                $rules['maskGenAlgorithm'] = self::mapInAlgoParams(...);
                $map = Maps\RSAES_OAEP_params::MAP;
                break;
            case 'id-mgf1':
                $map = Maps\MaskGenAlgorithm::MAP;
                break;
            default:
                return;
        }
        ASN1::disableCacheInvalidation();
        try {
            $algorithm['parameters'] = ASN1::map($temp, $map, $rules);
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    public function withKey(#[\SensitiveParameter] RSA\PrivateKey $key): self
    {
        $kek = &$key;

        $encryptedKey = (string) $this->constructed['encryptedKey'];
        if ($this->constructed['keyEncryptionAlgorithm']['algorithm'] == 'id-RSAES-OAEP') {
            $kek = $kek->withPadding(RSA::ENCRYPTION_OAEP);
            $algorithm = Arrays::subArray($this->constructed, 'keyEncryptionAlgorithm/parameters/hashAlgorithm')['algorithm'] ?? 'sha1';
            $kek = $kek->withHash(preg_replace('#^id-#', '', "$algorithm"));
            $algorithm = Arrays::subArray($this->constructed, 'keyEncryptionAlgorithm/parameters/maskGenAlgorithm')['algorithm'] ?? 'id-mgf1';
            if ($algorithm != 'id-mgf1') {
                throw new UnsupportedAlgorithmException("Unsupported maskGenAlgorithm ($algorithm) found - only id-mgf1 is supported");
            }
            $algorithm = Arrays::subArray($this->constructed, 'keyEncryptionAlgorithm/parameters/maskGenAlgorithm/parameters')['algorithm'] ?? 'sha1';
            $kek = $kek->withMGFHash(preg_replace('#^id-#', '', "$algorithm"));
            $algorithm = Arrays::subArray($this->constructed, 'keyEncryptionAlgorithm/parameters/pSourceAlgorithm')['algorithm'] ?? 'id-pSpecified';
            if ($algorithm != 'id-pSpecified') {
                throw new UnsupportedAlgorithmException("Unsupported maskGenAlgorithm ($algorithm) found - only id-mgf1 is supported");
            }
            $label = Arrays::subArray($this->constructed, 'keyEncryptionAlgorithm/parameters/pSourceAlgorithm')['parameters'] ?? '';
            $kek = $kek->withLabel("$label");
        } elseif ($this->constructed['keyEncryptionAlgorithm']['algorithm'] == 'rsaEncryption') {
            $kek = $kek->withPadding(RSA::ENCRYPTION_PKCS1);
        }

        $this->cms->cek = $kek->decrypt($encryptedKey);

        return $this;
    }

    public function matchesX509(X509 $x509): bool
    {
        return $x509->isIssuerOf($this->constructed['rid'], ['keyEncipherment']);
    }

    public function toString(array $options = []): string
    {
        return ASN1::encodeDER($this->constructed, Maps\KeyTransRecipientInfo::MAP);
    }
}
