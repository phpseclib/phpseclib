<?php

/**
 * Pure-PHP CMS / KeyAgreeRecipient Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode CMS / EnvelopedData / KeyAgreeRecipient files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\CMS\EnvelopedData;

use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\{Constructed, Maps};
use phpseclib4\File\CMS\EnvelopedData\KeyAgreeRecipient\EncryptedKey;

class KeyAgreeRecipient extends Recipient
{
    protected static function loadString(string $encoded): Constructed
    {
        $decoded = ASN1::decodeBER($encoded);
        $rules = [];
        $rules['keyEncryptionAlgorithm'] = self::mapInAlgoParams(...);
        $rules['recipientEncryptedKeys'] = self::mapInEncryptedKeys(...);
        return ASN1::mapConstructed($decoded, Maps\KeyAgreeRecipientInfo::MAP, $rules);
    }

    public static function mapInAlgoParams(Constructed $algorithm): void
    {
        if (!isset($algorithm['parameters'])) {
            return;
        }
        ASN1::disableCacheInvalidation();
        try {
            $temp = ASN1::decodeBER($algorithm['parameters']->getEncoded());
            $algorithm['parameters'] = ASN1::map($temp, Maps\AlgorithmIdentifier::MAP);
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    public static function mapInEncryptedKeys(Constructed $keys): void
    {
        ASN1::disableCacheInvalidation();
        try {
            foreach ($keys as $i => $key) {
                $keys[$i] = new EncryptedKey($key);
                $keys[$i]->parent = $keys;
                $keys[$i]->key = $i;
                $keys[$i]->depth = $keys->depth + 1;
            }
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    public function toString(array $options = []): string
    {
        return ASN1::encodeDER($this->constructed, Maps\KeyAgreeRecipientInfo::MAP);
    }

    protected function compile(): void
    {
        if (!$this->constructed instanceof Constructed) {
            $temp = self::load("$this");
            $this->constructed = $temp->constructed;
            return;
        }
        if ($this->constructed->hasEncoded()) {
            return;
        }
        $temp = self::load("$this");
        foreach ($temp as $key => $val) {
            if ($key === 'recipientEncryptedKeys') {
                continue;
            }
            $this->constructed[$key] = $val;
        }
    }

    /**
     * @return list<KeyAgreeRecipient\EncryptedKey>
     */
    public function getEncryptedKeys(): array
    {
        $result = [];
        foreach ($this->constructed['recipientEncryptedKeys'] as $key) {
            $result[] = $key;
        }
        return $result;
    }
}
