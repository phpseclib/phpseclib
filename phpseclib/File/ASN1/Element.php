<?php

/**
 * ASN.1 Raw Element
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2014-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\ASN1;

use function bin2hex;

/**
 * ASN.1 Raw Element
 *
 * An ASN.1 ANY mapping will return an ASN1\Element object. Use of this object
 * will also bypass the normal encoding rules in ASN1::encodeDER()
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class Element implements \Stringable
{
    /**
     * @var array{}|array{
     *     rawheader: string,
     *     content: string,
     *     start: int,
     *     headerlength: int,
     *     length: int,
     *     type: int,
     * }
     */
    public array $metadata = [];

    public function __construct(public string $value)
    {
    }

    /**
     * @return array{value: string}
     */
    public function __debugInfo(): array
    {
        return ['value' => bin2hex($this->value)];
    }

    public function __toString(): string
    {
        return $this->value;
    }

    public function getEncoded(): string
    {
        return $this->value;
    }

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
}
