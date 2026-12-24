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

use ArrayAccess;
use Countable;
use Iterator;
use Stringable;
use phpseclib4\File\ASN1\Constructed;
use phpseclib4\File\ASN1\Types\Choice;
use phpseclib4\File\CMS\EncryptedData;
use phpseclib4\File\Common\Traits\KeyDerivation;

use function array_keys;
use function count;
use function is_array;
use function is_string;

/**
 * @author  Jim Wigginton <terrafrost@php.net>
 * @implements ArrayAccess<string, mixed>
 * @implements Iterator<string, mixed>
 * @phpstan-consistent-constructor
 */
abstract class Recipient implements ArrayAccess, Countable, Iterator, Stringable
{
    use KeyDerivation;

    /**
     * @var Constructed|array<string, mixed>|null
     */
    public Constructed|array|null $recipient;
    public ?EncryptedData $cms = null;
    public ?Choice $parent = null;
    public int $depth = 0;
    public int|string $key;

    /**
     * @param Constructed|array<string, mixed>|null $recipient
     */
    public function __construct(Constructed|array|null $recipient = null)
    {
        $this->recipient = $recipient;
    }

    /**
     * Decodes a recipient of this type
     */
    abstract protected static function loadString(string $encoded): Constructed;

    /**
     * @param string|array<string, mixed>|Constructed $encoded
     */
    public static function load(string|array|Constructed $encoded): static
    {
        $recipient = new static();
        $recipient->recipient = is_string($encoded) ? static::loadString($encoded) : $encoded;
        return $recipient;
    }

    public function compile(): void
    {
        if (!$this->recipient instanceof Constructed) {
            $temp = self::load("$this");
            $this->recipient = $temp->recipient;
            return;
        }
        if ($this->recipient->hasEncoded()) {
            return;
        }
        $oldParent = $this->recipient->parent;
        $temp = self::load("$this");
        $this->recipient = $temp->recipient;
        $this->recipient->parent = $oldParent;
    }

    public function getEncoded(): string
    {
        $this->compile();
        return $this->recipient->getEncoded();
    }

    public function &offsetGet(mixed $offset): mixed
    {
        $this->compile();
        return $this->recipient[$offset];
    }

    public function offsetExists(mixed $offset): bool
    {
        return isset($this->recipient[$offset]);
    }

    public function offsetSet(mixed $offset, mixed $value): void
    {
        $this->recipient[$offset] = $value;
    }

    public function offsetUnset(mixed $offset): void
    {
        unset($this->recipient[$offset]);
    }

    public function count(): int
    {
        return is_array($this->recipient) ? count($this->recipient) : $this->recipient->count();
    }

    public function rewind(): void
    {
        $this->compile();
        $this->recipient->rewind();
    }

    public function current(): mixed
    {
        $this->compile();
        return $this->recipient->current();
    }

    public function key(): mixed
    {
        $this->compile();
        return $this->recipient->key();
    }

    public function next(): void
    {
        $this->compile();
        $this->recipient->next();
    }

    public function valid(): bool
    {
        $this->compile();
        return $this->recipient->valid();
    }

    /**
     * @return list<string>
     */
    public function keys(): array
    {
        return $this->recipient instanceof Constructed ? $this->recipient->keys() : array_keys($this->recipient);
    }

    public function __toString(): string
    {
        // @phpstan-ignore method.notFound (BI-032: all internal concrete Recipient subclasses implement toString())
        return $this->toString();
    }

    public function __debugInfo(): array
    {
        $this->compile();
        return $this->recipient->__debugInfo();
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(bool $convertPrimitives = false): array
    {
        $this->compile();
        return $this->recipient instanceof Constructed ? $this->recipient->toArray($convertPrimitives) : $this->recipient;
    }
}
