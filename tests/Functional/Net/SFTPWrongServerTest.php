<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Functional\Net;

use phpseclib4\Exception\ServiceUnavailableException;
use phpseclib4\Net\SFTP;
use PHPUnit\Framework\TestCase;

use function substr;

final class SFTPWrongServerTest extends TestCase
{
    public function testLoginToInvalidServer(): void
    {
        try {
            (new SFTP('dummy-server'))->login('username', 'password');
            self::fail('The connection to the non-existent server must not succeed.');
        } catch (ServiceUnavailableException $e) {
            // getaddrinfo message seems not to return stable text
            $this->assertSame(
                'Cannot connect to dummy-server:22. Error 0. php_network_getaddresses: getaddrinfo',
                substr($e->getMessage(), 0, 81)
            );
        }
    }
}
