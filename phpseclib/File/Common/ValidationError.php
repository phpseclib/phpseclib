<?php

/**
 * Why X509::validateSignature() or CRL::validateSignature() returned false
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\Common;

final class ValidationError implements \Stringable
{
    /**
     * @param int $depth which certificate in the chain the error is about: 0 for the certificate (or CRL) whose
     *     signature was being validated, 1 for its issuer, etc.
     * @param ?string $detail eg. the name of the extension or the URL that couldn't be downloaded. this can come
     *     from the certificate (or CRL) and the certificate might be an attacker's, so it, and getMessage(), need
     *     to be escaped before they're output, eg. in HTML
     */
    public function __construct(
        public readonly ValidationErrorReason $reason,
        public readonly int $depth = 0,
        public readonly ?string $detail = null
    ) {
    }

    public function getMessage(): string
    {
        return $this->reason->getDescription() . ($this->detail !== null ? ': ' . $this->detail : '');
    }

    public function __toString(): string
    {
        return $this->getMessage();
    }
}
