<?php

/**
 * Common Array Functions
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2025-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Common\Functions;

use ArrayAccess;
use Closure;
use phpseclib4\Exception\{InvalidStateException, UnexpectedValueException};

use function array_slice;
use function count;
use function explode;
use function implode;
use function is_array;

/**
 * Common Array Functions
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class Arrays
{
    /**
     * Get a reference to a subarray
     *
     * This is kinda like Laravel's Arr::set() / Arr::get() method with their dot notation
     * except that / is used as the component separator instead
     *
     * @param array<array-key, mixed>|ArrayAccess<array-key, mixed>|null $root
     */
    public static function &subArray(array|ArrayAccess|null &$root, string $path, bool $create = false): mixed
    {
        $false = null;

        if (!isset($root)) {
            // if you do "return false" you'll get this error:
            // Notice: Only variable references should be returned by reference
            return $false;
        }

        $node = &$root;
        foreach (explode('/', $path) as $i) {
            if (!is_array($node) && !$node instanceof ArrayAccess) {
                return $false;
            }

            if (!isset($node[$i])) {
                if (!$create) {
                    return $false;
                }

                $node[$i] = [];
            }

            $node = &$node[$i];
        }

        return $node;
    }

    /**
     * @param array<array-key, mixed>|ArrayAccess<array-key, mixed> $root
     */
    public static function &subArrayWithWildcards(array|ArrayAccess &$root, string $path, bool $create = false): mixed
    {
        $parts = explode('/', $path);
        $node = &$root;
        foreach ($parts as $k => $i) {
            // @phpstan-ignore isset.variable (ArrayAccess::offsetExists() may be true while its referenced child is null; preserve the path-specific exception.)
            if (!isset($node)) {
                $loc = implode('/', array_slice($parts, 0, $k));
                throw new UnexpectedValueException("Unable to find node for $loc");
            }

            if (!is_array($node) && !$node instanceof ArrayAccess) {
                $loc = implode('/', array_slice($parts, 0, $k));
                throw new UnexpectedValueException("$loc isn't an array or an instance of ArrayAccess");
            }

            if ($i === '*') {
                $path = implode('/', array_slice($parts, $k + 1));
                foreach ($node as $key => $val) {
                    if (empty($path)) {
                        return $val;
                    } else {
                        $val = &self::subArrayWithWildcards($node[$key], $path, $create);
                        return $val;
                    }
                }
                $loc = implode('/', array_slice($parts, 0, $k));
                throw new UnexpectedValueException("$loc wasn't found");
            }

            if (!isset($node[$i])) {
                if (!$create) {
                    $loc = implode('/', array_slice($parts, 0, $k));
                    throw new UnexpectedValueException("$loc wasn't found and the create flag wasn't set");
                }

                $node[$i] = [];
            }

            $node = &$node[$i];
        }

        return $node;
    }

    /**
     * @param array<array-key, mixed>|ArrayAccess<array-key, mixed> $root
     */
    public static function subArrayMapWithWildcards(array|ArrayAccess &$root, string $path, Closure $func): void
    {
        $parts = explode('/', $path);
        $node = &$root;
        foreach ($parts as $k => $i) {
            if (!is_array($node) && !$node instanceof ArrayAccess) {
                return;
            }

            if ($i === '*') {
                $path = implode('/', array_slice($parts, $k + 1));
                foreach ($node as $key => $val) {
                    if (empty($path)) {
                        $node[$key] = $func($val);
                    } elseif (is_array($node[$key]) || $node[$key] instanceof ArrayAccess) {
                        self::subArrayMapWithWildcards($node[$key], $path, $func);
                    }
                }
                return;
            }

            if (!isset($node[$i])) {
                return;
            }

            if ($k === count($parts) - 1) {
                $node[$i] = $func($node[$i]);
                return;
            }

            $node = &$node[$i];
        }

        throw new InvalidStateException('Reached supposedly unreachable section of code');
    }
}
