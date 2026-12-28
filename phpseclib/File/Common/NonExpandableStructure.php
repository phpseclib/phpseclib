<?php

/**
 * Base class for structures that aren't expanded when they're inside of something else
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\Common;

/**
 * Base class for structures that aren't expanded when they're inside of something else
 *
 * eg. print_r() on a SignedData shows the certs and CRLs in it as PEMs and toArray() leaves them as objects.
 * Calling print_r() or toArray() on the cert or CRL itself still expands it.
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class NonExpandableStructure extends Structure
{
    private bool $hideFullDecode = false;

    /**
     * Makes the next __debugInfo() call return the string representation
     */
    public function enableHideFullDecode(): void
    {
        $this->hideFullDecode = true;
    }

    public function __debugInfo(): array
    {
        if ($this->hideFullDecode) {
            $this->hideFullDecode = false;
            return ['value' => (string) $this];
        }
        return parent::__debugInfo();
    }
}
