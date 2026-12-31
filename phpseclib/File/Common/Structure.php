<?php

/**
 * Base class for specific ASN.1 structures
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\Common;

use phpseclib4\File\ASN1\Constructed;
use phpseclib4\File\ASN1\Types\Choice;

use function array_key_first;
use function array_keys;
use function count;

/**
 * Base class for specific ASN.1 structures (X509, CRL, CMS\SignedData\Signer, etc)
 *
 * Constructed represents any constructed ASN.1 value and has to be told which map to use. A Structure
 * knows what it is: it has its own map, its own constructor and its own helper methods. That's why a cert
 * in a SignedData is an X509 object instead of a Constructed that happens to contain a cert.
 *
 * Constructed is how the decoded data is stored. It's not a parent class because X509, for example, is
 * created from a public key - not from the offsets and lengths of something that's already been decoded.
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 * @implements \ArrayAccess<string, mixed>
 * @implements \Iterator<string, mixed>
 */
abstract class Structure implements \ArrayAccess, \Countable, \Iterator, \Stringable
{
    /**
     * @var Constructed|array<string, mixed>
     */
    protected Constructed|array $constructed = [];

    /**
     * @param string|array<string, mixed>|Constructed $encoded
     */
    abstract public static function load(string|array|Constructed $encoded): self;

    /**
     * @param array<string, mixed> $options
     */
    abstract public function toString(array $options = []): string;

    public function __toString(): string
    {
        return $this->toString();
    }

    /**
     * Makes $this->constructed a Constructed object whose encoding is up to date
     *
     * @phpstan-assert Constructed $this->constructed
     */
    protected function compile(): void
    {
        $parent = null;
        if ($this->constructed instanceof Constructed) {
            if ($this->constructed->hasEncoded()) {
                return;
            }
            $parent = $this->constructed->parent;
        }
        $this->constructed = static::load($this->toString(['binary' => true]))->constructed;
        $this->constructed->parent = $parent;
    }

    public function getEncoded(): string
    {
        $this->compile();
        return $this->constructed->getEncoded();
    }

    /**
     * Makes changes to this structure invalidate the cached encoding of what it's in, eg. a certificate in a CMS
     */
    public function setParent(Choice|Constructed $parent): void
    {
        $this->compile();
        $this->constructed->parent = $parent;
    }

    public function hasEncoded(): bool
    {
        return $this->constructed instanceof Constructed && $this->constructed->hasEncoded();
    }

    public function getTag(): int
    {
        // changing the contents doesn't change the tag so only arrays need to be compiled
        if (!$this->constructed instanceof Constructed) {
            $this->compile();
        }
        return $this->constructed->getTag();
    }

    public function &offsetGet(mixed $offset): mixed
    {
        $this->compile();
        return $this->constructed[$offset];
    }

    public function offsetExists(mixed $offset): bool
    {
        return isset($this->constructed[$offset]);
    }

    public function offsetSet(mixed $offset, mixed $value): void
    {
        $this->constructed[$offset] = $value;
    }

    public function offsetUnset(mixed $offset): void
    {
        unset($this->constructed[$offset]);
    }

    public function count(): int
    {
        return count($this->constructed);
    }

    public function rewind(): void
    {
        $this->compile();
        $this->constructed->rewind();
    }

    public function current(): mixed
    {
        $this->compile();
        return $this->constructed->current();
    }

    public function key(): mixed
    {
        $this->compile();
        return $this->constructed->key();
    }

    public function next(): void
    {
        $this->compile();
        $this->constructed->next();
    }

    public function valid(): bool
    {
        $this->compile();
        return $this->constructed->valid();
    }

    /**
     * @return list<string>
     */
    public function keys(): array
    {
        return $this->constructed instanceof Constructed ? $this->constructed->keys() : array_keys($this->constructed);
    }

    public function firstKey(): mixed
    {
        return $this->constructed instanceof Constructed ? $this->constructed->firstKey() : array_key_first($this->constructed);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(bool $convertPrimitives = false): array
    {
        $this->compile();
        return $this->constructed->toArray($convertPrimitives);
    }

    public function __debugInfo(): array
    {
        $this->compile();
        return $this->constructed->__debugInfo();
    }
}
