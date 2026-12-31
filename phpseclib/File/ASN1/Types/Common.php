<?php

/**
 * Generic ASN.1 Type Helper functions
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2025-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\ASN1\Types;

use phpseclib4\Exception\BadMethodCallException;
use phpseclib4\File\ASN1;

use function get_object_vars;
use function strlen;

/**
 * Generic ASN.1 Type Helper functions
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
trait Common
{
    /**
     * @var array{
     *     rawheader?: string,
     *     content?: string,
     *     start?: int,
     *     headerlength?: int,
     *     length?: int,
     *     type?: int,
     *     wrapping?: string,
     *     forcedCache?: true,
     * }
     */
    public array $metadata = [];

    /**
     * @param array{
     *     rawheader: string,
     *     content: string,
     *     start: int,
     *     headerlength: int,
     *     length: int,
     *     type: int,
     * } $metadata
     */
    public function addMetadata(array $metadata): void
    {
        $this->metadata = $metadata;
    }

    public function enableForcedCache(): void
    {
        $this->metadata['forcedCache'] = true;
    }

    public function disableForcedCache(): void
    {
        unset($this->metadata['forcedCache']);
    }

    public function isCacheForced(): bool
    {
        return isset($this->metadata['forcedCache']);
    }

    public function setWrapping(string $wrapping): void
    {
        $this->metadata['wrapping'] = $wrapping;
    }

    public function hasWrapping(): bool
    {
        return !empty($this->metadata['wrapping']);
    }

    public function getEncodedWithWrapping(): string
    {
        return ($this->metadata['wrapping'] ?? '') . $this->metadata['rawheader'] . $this->metadata['content'];
    }

    public function hasEncoded(): bool
    {
        return isset($this->metadata['content'], $this->metadata['rawheader']);
    }

    /**
     * Returns the encoding, eg. so that it can be put in an Element
     *
     * A value that was neither decoded nor encoded is encoded here
     */
    public function getEncoded(): string
    {
        if (!isset($this->metadata['content'], $this->metadata['rawheader'])) {
            // a copy is encoded since encodeDER() caches the encoding and hasEncoded() should keep saying
            // whether this value itself has one
            return ASN1::encodeDER(clone $this, ['type' => ASN1::TYPE_ANY]);
        }
        return $this->metadata['rawheader'] . $this->metadata['content'];
    }

    public function getEncodedWithoutHeader(): string
    {
        if (!isset($this->metadata['content'])) {
            throw new BadMethodCallException('Encoded data is not available');
        }
        return $this->metadata['content'];
    }

    public function getEncodedLength(): int
    {
        return strlen($this->getEncoded());
    }

    public function setEncoded(string $header, string $encoded): void
    {
        $this->metadata['rawheader'] = $header;
        $this->metadata['content'] = $encoded;
    }

    // doesn't work on UTCTime or GeneralizedTime per https://github.com/php/php-src/issues/11310
    public function __debugInfo(): array
    {
        $temp = get_object_vars($this);
        unset($temp['metadata']);
        return $temp;
    }

    public function hasTypeID(): bool
    {
        try {
            $this->getTypeID();
            return true;
        } catch (\Exception) {
            return false;
        }
    }

    public function getTypeID(): int
    {
        $reflection = new \ReflectionClassConstant(static::class, 'TYPE');
        return $reflection->getValue();
    }
}
