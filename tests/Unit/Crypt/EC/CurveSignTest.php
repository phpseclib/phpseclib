<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2015 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\Crypt\EC;

use phpseclib3\Crypt\EC;
use phpseclib3\Exception\BadConfigurationException;

class CurveSignTest extends CurveTestCase
{
    /**
     * Sign with internal engine, verify with best engine
     *
     * @requires PHP 7.0
     */
    /** @dataProvider curves */
    public function testInternalSign($name)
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
            } catch (BadConfigurationException $e) {
            }
        }

        // reset engine
        EC::forceEngine();
    }
}
