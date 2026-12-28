<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\System\SSH\Agent;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\{DSA, EC, RSA};
use phpseclib4\File\{CMS, X509};
use phpseclib4\File\CMS\SignedData;
use phpseclib4\System\SSH\Agent\Identity;
use phpseclib4\Tests\PhpseclibTestCase;

use function fopen;
use function in_array;
use function stream_get_wrappers;
use function stream_wrapper_register;

final class IdentityTest extends PhpseclibTestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!in_array('fakeagent', stream_get_wrappers())) {
            stream_wrapper_register('fakeagent', FakeAgentStream::class);
        }
    }

    /**
     * @return array<string, array{DSA\PrivateKey|EC\PrivateKey|RSA\PrivateKey, ?string, string}>
     */
    public static function keys(): array
    {
        return [
            'rsa sha1' => [RSA::createKey(1024), null, 'sha1WithRSAEncryption'],
            'rsa sha256' => [RSA::createKey(1024), 'sha256', 'sha256WithRSAEncryption'],
            'rsa sha512' => [RSA::createKey(1024), 'sha512', 'sha512WithRSAEncryption'],
            'nistp256' => [EC::createKey('nistp256'), null, 'ecdsa-with-SHA256'],
            'nistp384' => [EC::createKey('nistp384'), null, 'ecdsa-with-SHA384'],
            'nistp521' => [EC::createKey('nistp521'), null, 'ecdsa-with-SHA512'],
            'Ed25519' => [EC::createKey('Ed25519'), null, 'id-Ed25519'],
            'dsa' => [DSA::createKey(1024, 160), null, 'id-dsa-with-sha1'],
        ];
    }

    private static function createIdentity(PrivateKey $key, ?string $hash): Identity
    {
        FakeAgentStream::$key = $key;
        $identity = (new Identity(fopen('fakeagent://', 'r+')))
            ->withPublicKey($key->getPublicKey())
            ->withPublicKeyBlob('blob');
        return isset($hash) ? $identity->withHash($hash) : $identity;
    }

    #[DataProvider('keys')]
    public function testSignX509(PrivateKey $key, ?string $hash, string $algorithm): void
    {
        $identity = self::createIdentity($key, $hash);

        $x509 = new X509($identity->getPublicKey());
        $x509->setDN('O=phpseclib agent');
        $identity->sign($x509);

        $x509 = X509::load("$x509");
        $this->assertSame($algorithm, (string) $x509['signatureAlgorithm']['algorithm']);
        $this->assertTrue($x509->validateSignature(false));
    }

    #[DataProvider('keys')]
    public function testSignCMS(PrivateKey $key, ?string $hash, string $algorithm): void
    {
        $identity = self::createIdentity($key, $hash);

        $x509 = new X509($identity->getPublicKey());
        $x509->setDN('O=phpseclib agent');
        $x509->makeCA();
        $identity->sign($x509);

        $cms = new SignedData('hello, world!');
        $signer = $cms->addSigner($x509);
        $identity->sign($signer);

        $cms = CMS::load("$cms");
        $this->assertSame($algorithm, (string) $cms['content']['signerInfos'][0]['signatureAlgorithm']['algorithm']);
        $this->assertTrue($cms->validateSignature(false));
    }

    public function testSignString(): void
    {
        $key = EC::createKey('nistp256');
        $identity = self::createIdentity($key, null);

        // signing a string returns what ssh-agent returned, which is what SSH2 needs
        $signature = $identity->sign('hello, world!');
        $this->assertStringStartsWith(Strings::packSSH2('s', 'ecdsa-sha2-nistp256'), $signature);
        $this->assertTrue($key->getPublicKey()->withSignatureFormat('SSH2')->verify('hello, world!', $signature));
    }
}
