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

use phpseclib4\File\ASN1\Constructed;
use phpseclib4\File\ASN1\Types\Choice;
use phpseclib4\File\CMS\EncryptedData;
use phpseclib4\File\Common\Structure;
use phpseclib4\File\Common\Traits\KeyDerivation;

use function is_string;

/**
 * @author  Jim Wigginton <terrafrost@php.net>
 * @phpstan-consistent-constructor
 */
abstract class Recipient extends Structure
{
    use KeyDerivation;

    public ?EncryptedData $cms = null;
    public ?Choice $parent = null;
    public int $depth = 0;
    public int|string $key;

    /**
     * @param Constructed|array<string, mixed>|null $recipient
     */
    public function __construct(Constructed|array|null $recipient = null)
    {
        $this->constructed = $recipient ?? [];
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
        $recipient->constructed = is_string($encoded) ? static::loadString($encoded) : $encoded;
        return $recipient;
    }
}
