<?php

declare(strict_types=1);

/**
 * Finite Field Integer Base Class
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2017-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib4\Math\Common\FiniteField;

use JsonSerializable;

/**
 * Finite Field Integer
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class Integer implements JsonSerializable
{
    /**
     * JSON Serialize
     *
     * Will be called, automatically, when json_encode() is called on a BigInteger object.
     *
     * PHP Serialize isn't supported because unserializing would require the factory be
     * serialized as well and that just sounds like too much
     *
     * @return array{hex: string}
     */
    public function jsonSerialize(): mixed
    {
        return ['hex' => $this->toHex()];
    }

    /**
     * Converts an Integer to a hex string (eg. base-16).
     */
    abstract public function toHex(): string;

    abstract public function toBytes(): string;
}
