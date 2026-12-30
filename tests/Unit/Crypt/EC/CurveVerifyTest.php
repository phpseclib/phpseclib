<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2015 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\Crypt\EC;

use phpseclib3\Crypt\EC;
use phpseclib3\Exception\BadConfigurationException;

class CurveVerifyTest extends CurveTestCase
{
    /**
     * Sign with best engine, verify with internal engine
     *
     * @requires PHP 7.0
     */
    /** @dataProvider curves */
    public function testInternalVerify($name)
    {
        self::skipSlowCurves($name);

        $plaintext = 'zzz';

        $engines = ['libsodium', 'OpenSSL'];
        $sig = null;
        foreach ($engines as $engine) {
            try {
                EC::forceEngine($engine);
                $privatekey = EC::createKey($name);
                $publickey = $privatekey->getPublicKey();
                $sig = $privatekey->sign($plaintext);
                break;
            } catch (BadConfigurationException $e) {
            }
        }
        if (!isset($sig)) {
            EC::forceEngine();
            self::markTestSkipped('Only the PHP engine supports this curve, and testInternalSign already verifies its signatures');
        }

        EC::forceEngine('PHP');
        $this->assertTrue($publickey->verify($plaintext, $sig));

        // reset engine
        EC::forceEngine();
    }
}
