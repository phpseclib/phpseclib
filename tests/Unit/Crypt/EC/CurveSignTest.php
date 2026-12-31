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

final class CurveSignTest extends CurveTestCase
{
    /**
     * Sign with internal engine, verify with best engine
     */
    #[DataProvider('curves')]
    public function testInternalSign(string $name): void
    {
        self::skipSlowCurves($name);

        $plaintext = 'zzz';

        EC::forceEngine('PHP');
        $privatekey = EC::createKey($name);
        $publickey = $privatekey->getPublicKey();
        $sig = $privatekey->sign($plaintext);

        $engines = ['libsodium', 'OpenSSL', 'PHP'];
        foreach ($engines as $engine) {
            try {
                EC::forceEngine($engine);
                $this->assertTrue($publickey->verify($plaintext, $sig));
                break;
            } catch (BadConfigurationException) {
            }
        }

        // reset engine
        EC::forceEngine();
    }
}
