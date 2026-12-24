<?php

/**
 * PublicKey interface
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2019-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\Common;

/**
 * PublicKey interface
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
interface PublicKey
{
    /**
     * @param string|array{r: \phpseclib4\Math\BigInteger, s: \phpseclib4\Math\BigInteger} $signature
     */
    public function verify(string $message, string|array $signature): bool;
    /**
     * @param array<string, mixed> $options
     */
    public function toString(string $type, array $options = []): string;
    public function getFingerprint(string $algorithm): string;
}
