<?php

/**
 * UnexpectedValueException
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2022-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Exception;

use RuntimeException;

/**
 * UnexpectedValueException
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class UnexpectedValueException extends RuntimeException implements BaseException
{
}
