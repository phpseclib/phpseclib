<?php

/**
 * ReadBytes trait
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2022-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\System\SSH\Common\Traits;

use phpseclib4\Exception\{ConnectionClosedException, ResourceLimitException, UnexpectedValueException};

use function current;
use function fread;
use function strlen;
use function unpack;

/**
 * @author  Jim Wigginton <terrafrost@php.net>
 */
trait ReadBytes
{
    /**
     * Read data
     */
    public function readBytes(int $length): string
    {
        $temp = fread($this->fsock, $length);
        if ($temp === false) {
            throw new ConnectionClosedException('\fread() failed.');
        }
        if (strlen($temp) !== $length) {
            throw new UnexpectedValueException("Expected $length bytes; got " . strlen($temp));
        }
        return $temp;
    }

    /**
     * Read an agent message
     *
     * The length is checked before it's read because fread() allocates that many bytes up front
     */
    public function readMessage(): string
    {
        $length = current(unpack('N', $this->readBytes(4)));
        // 256 * 1024 is what AGENT_MAX_LEN is set to in OpenSSH's ssh-agent.c, per
        // https://github.com/openssh/openssh-portable/blob/V_9_9_P1/ssh-agent.c#L99
        if ($length < 1 || $length > 256 * 1024) {
            throw new ResourceLimitException("Agent message length ($length) is out of range");
        }
        return $this->readBytes($length);
    }
}
