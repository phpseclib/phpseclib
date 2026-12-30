<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\EC;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Crypt\EC;
use phpseclib4\Exception\BadConfigurationException;

final class CurveVerifyTest extends CurveTestCase
{
    /**
     * Sign with best engine, verify with internal engine
     */
    #[DataProvider('curves')]
    public function testInternalVerify(string $name): void
    {
        self::skipSlowCurves($name);

        $plaintext = 'zzz';

        $engines = ['libsodium', 'OpenSSL'];
        foreach ($engines as $engine) {
            try {
                EC::forceEngine($engine);
                $privatekey = EC::createKey($name);
                $publickey = $privatekey->getPublicKey();
                $sig = $privatekey->sign($plaintext);
            } catch (BadConfigurationException) {
                continue;
            }

            EC::forceEngine('PHP');
            $this->assertTrue($publickey->verify($plaintext, $sig));

            // reset engine
            EC::forceEngine();
            return;
        }

        EC::forceEngine();
        self::markTestSkipped('Only the PHP engine supports this curve, and testInternalSign already verifies its signatures');
    }
}
