<?php

/**
 * Pure-PHP CMS / PasswordRecipient Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode CMS / EnvelopedData / PasswordRecipient files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\CMS\EnvelopedData;

use phpseclib4\Exception\{UnexpectedValueException, UnsupportedAlgorithmException};
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\{Constructed, Maps};

use function ord;
use function substr;

class PasswordRecipient extends Recipient implements DerivableKey, SearchableKey
{
    protected static function loadString(string $encoded): Constructed
    {
        $rules = [];
        $rules['keyDerivationAlgorithm'] = self::mapInAlgoParams(...);
        $rules['keyEncryptionAlgorithm'] = self::mapInAlgoParams(...);
        $decoded = ASN1::decodeBER($encoded);
        return ASN1::mapConstructed($decoded, Maps\PasswordRecipientInfo::MAP, $rules);
    }

    public static function mapInAlgoParams(Constructed $algorithm): void
    {
        if (!isset($algorithm['parameters'])) {
            return;
        }
        $temp = ASN1::decodeBER($algorithm['parameters']->getEncoded());
        $temp = match ((string) $algorithm['algorithm']) {
            'id-alg-PWRI-KEK' => ASN1::map($temp, Maps\AlgorithmIdentifier::MAP),
            'id-PBKDF2' => ASN1::map($temp, Maps\PBKDF2params::MAP),
            default => null,
        };
        ASN1::disableCacheInvalidation();
        try {
            if (isset($temp)) {
                $algorithm['parameters'] = $temp;
            }
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    public function withPassword(#[\SensitiveParameter] string $password): self
    {
        if ($this->constructed['keyEncryptionAlgorithm']['algorithm'] != 'id-alg-PWRI-KEK') {
            throw new UnsupportedAlgorithmException(
                'id-alg-PWRI-KEK is the only supported keyEncryptionAlgorithm (' .
                $this->constructed['keyEncryptionAlgorithm']['algorithm'] . ' found)'
            );
        }

        // see https://datatracker.ietf.org/doc/html/rfc3211
        $keyCipher = self::getPBES2EncryptionObject((string) $this->constructed['keyEncryptionAlgorithm']['parameters']['algorithm']);
        $keyCipher->disablePadding();
        self::setupPBKDF2($this->constructed['keyDerivationAlgorithm'], $password, $keyCipher);

        $blockSize = $keyCipher->getBlockLengthInBytes();

        $encrypted = (string) $this->constructed['encryptedKey'];
        $keyCipher->setIV(substr($encrypted, 0, $blockSize));
        $result = $keyCipher->decrypt(substr($encrypted, $blockSize));
        $keyCipher->setIV(substr($result, -$keyCipher->getBlockLengthInBytes()));
        $result = $keyCipher->decrypt(substr($encrypted, 0, $blockSize)) . $result;
        $keyCipher->setIV((string) $this->constructed['keyEncryptionAlgorithm']['parameters']['parameters']);
        $result = $keyCipher->decrypt($result);

        $length = ord($result[0]);
        $cek = substr($result, 4, $length);
        $keyCheck = ~substr($result, 1, 3);
        if (substr($cek, 0, 3) != $keyCheck) {
            throw new UnexpectedValueException('keyCheck failed');
        }

        $this->cms->cek = $cek;

        return $this;
    }

    public function toString(array $options = []): string
    {
        return ASN1::encodeDER($this->constructed, Maps\PasswordRecipientInfo::MAP);
    }
}
