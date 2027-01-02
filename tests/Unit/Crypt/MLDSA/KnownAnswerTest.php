<?php

/**
 * @author    Adriel Cavalcante
 * @copyright 2026 Adriel Cavalcante
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\MLDSA;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Crypt\MLDSA;
use phpseclib4\Crypt\MLDSA\Formats\Keys\PKCS8;
use phpseclib4\Crypt\MLDSA\{PrivateKey, PublicKey};

use function dirname;
use function openssl_error_string;
use function openssl_pkey_export;
use function openssl_pkey_get_private;
use function rtrim;
use function strlen;
use function substr;

/**
 * Known answer tests with the NIST ACVP vectors (acvp-ML-DSA-FIPS204.json)
 *
 * What the OpenSSL engine can be checked against: the public key derived from a seed or from an
 * expanded private key, the verification of the NIST signatures (pure ML-DSA, empty context) and
 * the sigVer verdicts. What it can't: signature bytes (openssl_sign() only makes hedged signatures),
 * context strings (openssl_sign() / openssl_verify() can't take one) and HashML-DSA (not in OpenSSL).
 * Those vectors are in the fixture already and their tests are skipped until there's a pure-PHP engine.
 */
final class KnownAnswerTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        self::requireEngine();
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function keyGenVectors(): array
    {
        return self::vectors('keyGen');
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function keyGenVectorsWithExpandedKey(): array
    {
        return self::vectors('keyGen', static fn (array $case): bool => isset($case['sk']));
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function sigGenVectors(): array
    {
        return self::vectors('sigGen', static fn (array $case) => $case['opensslTestable']);
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function sigGenVectorsWithContext(): array
    {
        return self::vectors('sigGen', static fn (array $case): bool => $case['context'] !== '');
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function sigVerVectors(): array
    {
        return self::vectors('sigVer', static fn (array $case) => $case['opensslTestable']);
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function sigVerVectorsWithContext(): array
    {
        return self::vectors('sigVer', static fn (array $case): bool => $case['preHash'] == 'pure' && $case['context'] !== '');
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function sigVerPreHashVectors(): array
    {
        return self::vectors('sigVer', static fn (array $case): bool => $case['preHash'] == 'preHash');
    }

    /**
     * ML-DSA.KeyGen: the public key derived from the seed is the one NIST expects
     *
     * @param array<string, mixed> $case
     */
    #[DataProvider('keyGenVectors')]
    public function testKeyGen(array $case): void
    {
        $private = MLDSA::loadFormat('Raw', ['parameterSet' => $case['parameterSet'], 'seed' => $case['seed']]);
        $this->assertInstanceOf(PrivateKey::class, $private);

        $public = $private->getPublicKey();
        $this->assertSame($case['parameterSet'], $public->getParameterSet());

        $expected = PKCS8::savePublicKey($case['parameterSet'], $case['pk']);
        $this->assertSame($expected, $public->toString('PKCS8'));
        $this->assertStringEndsWith($case['pk'], $public->toString('PKCS8', ['binary' => true]));
    }

    /**
     * The expanded private key (sk) gives the same public key as the seed
     *
     * @param array<string, mixed> $case
     */
    #[DataProvider('keyGenVectorsWithExpandedKey')]
    public function testPublicKeyFromExpandedKey(array $case): void
    {
        $private = MLDSA::loadFormat('Raw', ['parameterSet' => $case['parameterSet'], 'expandedKey' => $case['sk']]);
        $this->assertInstanceOf(PrivateKey::class, $private);
        $public = $private->getPublicKey();
        $this->assertStringEndsWith($case['pk'], $public->toString('PKCS8', ['binary' => true]));

        $private = MLDSA::loadFormat('Raw', ['parameterSet' => $case['parameterSet'], 'seed' => $case['seed'], 'expandedKey' => $case['sk']]);
        $this->assertInstanceOf(PrivateKey::class, $private);
        $public = $private->getPublicKey();
        $this->assertStringEndsWith($case['pk'], $public->toString('PKCS8', ['binary' => true]));
    }

    /**
     * The seed expands to the expanded private key NIST expects
     *
     * phpseclib never expands the seed itself (it saves what it has) so this goes through
     * openssl_pkey_export(), which writes the both CHOICE of RFC 9881.
     *
     * @param array<string, mixed> $case
     */
    #[DataProvider('keyGenVectorsWithExpandedKey')]
    public function testSeedExpansion(array $case): void
    {
        $private = MLDSA::loadFormat('Raw', ['parameterSet' => $case['parameterSet'], 'seed' => $case['seed']]);

        $key = openssl_pkey_get_private($private->toString('PKCS8'));
        $this->assertNotFalse($key);

        $exported = '';
        // the config file is the one RSA::createKey() uses; the system wide one might not be loadable
        $config = ['config' => dirname(__DIR__, 4) . '/phpseclib/openssl.cnf'];
        if (!openssl_pkey_export($key, $exported, null, $config)) {
            $error = openssl_error_string();
            while (openssl_error_string() !== false) {
            }
            self::markTestSkipped('openssl_pkey_export() does not work in this environment: ' . $error);
        }

        $components = PKCS8::load($exported);
        $this->assertSame($case['parameterSet'], $components['parameterSet']);
        $this->assertSame($case['seed'], $components['seed']);
        $this->assertSame($case['sk'], $components['expandedKey']);

        // and the exported key loads back into phpseclib as a both key (OpenSSL ends its PEMs with a newline)
        $this->assertSameNL(rtrim($exported), MLDSA::load($exported)->toString('PKCS8'));
    }

    /**
     * ML-DSA.Verify of the signatures NIST generated (pure ML-DSA, empty context)
     *
     * @param array<string, mixed> $case
     */
    #[DataProvider('sigGenVectors')]
    public function testSigGen(array $case): void
    {
        $private = MLDSA::loadFormat('Raw', ['parameterSet' => $case['parameterSet'], 'expandedKey' => $case['sk']]);
        $this->assertInstanceOf(PrivateKey::class, $private);
        $public = $private->getPublicKey();

        $this->assertSame(MLDSA::PARAMETER_SETS[$case['parameterSet']]['signature'], strlen($case['signature']));
        $this->assertTrue($public->verify($case['message'], $case['signature']));
        $this->assertFalse($public->verify($case['message'] . "\0", $case['signature']));
        $this->assertFalse($public->verify(substr($case['message'], 1), $case['signature']));

        // a fresh signature over the same message verifies too (its bytes differ: OpenSSL hedges)
        $signature = $private->sign($case['message']);
        $this->assertSame(strlen($case['signature']), strlen($signature));
        $this->assertTrue($public->verify($case['message'], $signature));
    }

    /**
     * The sigVer verdicts (the three cases without a context all have tampered signatures or messages)
     *
     * @param array<string, mixed> $case
     */
    #[DataProvider('sigVerVectors')]
    public function testSigVer(array $case): void
    {
        $public = MLDSA::loadFormat('Raw', ['parameterSet' => $case['parameterSet'], 'publicKey' => $case['pk']]);
        $this->assertInstanceOf(PublicKey::class, $public);

        $this->assertSame($case['testPassed'], $public->verify($case['message'], $case['signature']), (string) $case['reason']);
    }

    /**
     * @param array<string, mixed> $case
     */
    #[DataProvider('sigGenVectors')]
    public function testDeterministicSignature(array $case): void
    {
        self::markTestSkipped("$case[parameterSet] tcId $case[tcId] needs a pure PHP engine: ext/openssl only makes hedged (randomized) signatures, so the deterministic signature bytes can't be reproduced");
    }

    /**
     * @param array<string, mixed> $case
     */
    #[DataProvider('sigGenVectorsWithContext')]
    public function testSigGenWithContext(array $case): void
    {
        self::markTestSkipped("$case[parameterSet] tcId $case[tcId] needs a pure PHP engine: context strings are not reachable through ext/openssl");
    }

    /**
     * @param array<string, mixed> $case
     */
    #[DataProvider('sigVerVectorsWithContext')]
    public function testSigVerWithContext(array $case): void
    {
        self::markTestSkipped("$case[parameterSet] tcId $case[tcId] needs a pure PHP engine: context strings are not reachable through ext/openssl");
    }

    /**
     * @param array<string, mixed> $case
     */
    #[DataProvider('sigVerPreHashVectors')]
    public function testPreHash(array $case): void
    {
        self::markTestSkipped("$case[parameterSet] tcId $case[tcId] ($case[hashAlg]) needs a pure PHP engine: HashML-DSA does not exist in OpenSSL");
    }
}
