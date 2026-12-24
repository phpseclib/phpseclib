<?php

/**
 * PrivateKey interface
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2019-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\Common;

use phpseclib4\File\Common\Signable;

/**
 * PrivateKey interface
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
interface PrivateKey
{
    /**
     * @return string|array{r: \phpseclib4\Math\BigInteger, s: \phpseclib4\Math\BigInteger}
     */
    public function sign(string|Signable $source): string|array;
    public function getPublicKey(): PublicKey;
    /**
     * @param array<string, mixed> $options
     */
    public function toString(string $type, array $options = []): string;

    /**
     * @return static
     */
    public function withPassword(#[\SensitiveParameter] ?string $password = null): PrivateKey;
    /**
     * @return static
     */
    public function withoutPassword(): PrivateKey;
}
