<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2016-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\DSA;

use PHPUnit\Framework\Attributes\Depends;
use phpseclib4\Crypt\DSA;
use phpseclib4\Crypt\DSA\Parameters;
use phpseclib4\Exception\BadConfigurationException;
use phpseclib4\Exception\InvalidArgumentException;
use phpseclib4\Exception\NoKeyLoadedException;
use phpseclib4\Tests\PhpseclibTestCase;

final class CreateKeyTest extends PhpseclibTestCase
{
    public function testCreateParameters(): Parameters
    {
        $dsa = DSA::createParameters();
        $this->assertMatchesRegularExpression('#BEGIN DSA PARAMETERS#', "$dsa");

        $invalidParametersRejected = false;
        try {
            DSA::createParameters(100, 100);
        } catch (InvalidArgumentException) {
            $invalidParametersRejected = true;
        }
        $this->assertTrue($invalidParametersRejected, 'Invalid DSA parameter sizes must be rejected.');

        $dsa = DSA::createParameters(512, 160);
        $this->assertMatchesRegularExpression('#BEGIN DSA PARAMETERS#', "$dsa");

        return $dsa;
    }

    #[Depends('testCreateParameters')]
    public function testCreateKey(Parameters $params): void
    {
        // libsodium doesn't support DSA but it still ought not result in any errors outside of the BadConfigurationException being thrown
        $engines = ['libsodium', 'OpenSSL', 'PHP'];
        foreach ($engines as $engine) {
            try {
                DSA::forceEngine($engine);

                $privatekey = DSA::createKey();
                $this->assertTrue($privatekey->getPublicKey()->verify('zzz', $privatekey->sign('zzz')));

                $privatekey = DSA::createKey($params);
                $this->assertTrue($privatekey->getPublicKey()->verify('zzz', $privatekey->sign('zzz')));
                $this->assertSame("$params", "{$privatekey->getParameters()}");

                $privatekey = DSA::createKey(512, 160);
                $this->assertTrue($privatekey->getPublicKey()->verify('zzz', $privatekey->sign('zzz')));
                $this->assertSame(['L' => 512, 'N' => 160], $privatekey->getLength());
            } catch (BadConfigurationException) {
            }
        }
        // reset
        DSA::forceEngine();
    }

    public function testGetFormat(): void
    {
        $this->expectNotToPerformAssertions();
        $key = DSA::createKey();
        try {
            $key->getLoadedFormat();
            $this->fail('Generated keys should not have a loaded format');
        } catch (NoKeyLoadedException) {
        }
        try {
            $key->getPublicKey()->getLoadedFormat();
            $this->fail('The public keys of generated keys should not have a loaded format');
        } catch (NoKeyLoadedException) {
        }
    }

    public function testCreateKeyWithOpenSSL(): void
    {
        try {
            DSA::forceEngine('OpenSSL');
            $params = DSA::createParameters(1024, 160);
            $privatekey = DSA::createKey($params);
        } catch (BadConfigurationException) {
            DSA::forceEngine();
            self::markTestSkipped('OpenSSL is unable to create DSA keys');
        }
        DSA::forceEngine();

        // openssl_pkey_new() used to ignore the parameters and create a key with its own parameters
        $this->assertSame("$params", "{$privatekey->getParameters()}");
        $this->assertSame(['L' => 1024, 'N' => 160], $privatekey->getLength());
    }
}
