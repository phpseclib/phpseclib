<?php

/**
 * Raw DSA Key Handler
 *
 * PHP version 8.1+
 *
 * Reads and creates arrays as DSA keys
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\DSA\Formats\Keys;

use SensitiveParameter;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Math\BigInteger;

use function array_intersect_key;

/**
 * Raw DSA Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class Raw
{
    /**
     * Break a public or private key down into its constituent components
     *
     * @param array<BigInteger|array<int, BigInteger>> $key
     * @return array{
     *     p: BigInteger,
     *     q: BigInteger,
     *     g: BigInteger,
     *     x?: BigInteger,
     *     y?: BigInteger,
     * }
     */
    public static function load(
        #[SensitiveParameter] array $key,
        #[SensitiveParameter] ?string $password = null
    ): array {
        switch (true) {
            case !isset($key['p']) || !isset($key['q']) || !isset($key['g']):
            case !$key['p'] instanceof BigInteger:
            case !$key['q'] instanceof BigInteger:
            case !$key['g'] instanceof BigInteger:
            case !isset($key['x']) && !isset($key['y']):
            case isset($key['x']) && !$key['x'] instanceof BigInteger:
            case isset($key['y']) && !$key['y'] instanceof BigInteger:
                throw new UnexpectedValueException('Key appears to be malformed');
        }

        $options = ['p' => 1, 'q' => 1, 'g' => 1, 'x' => 1, 'y' => 1];

        return array_intersect_key($key, $options);
    }
}
