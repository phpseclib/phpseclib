<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\RSA;

use SensitiveParameter;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Math\BigInteger;

class InvisibleFormat
{
    public const IS_INVISIBLE = true;

    /**
     * @return array{isPublicKey: true, modulus: BigInteger, publicExponent: BigInteger}
     */
    public static function load(#[SensitiveParameter] string $key): array
    {
        if ($key !== 'invisible') {
            throw new UnexpectedValueException('Not an invisible key');
        }

        return [
            'isPublicKey' => true,
            'modulus' => new BigInteger('b1a7e4c5d9f3', 16),
            'publicExponent' => new BigInteger(65537),
        ];
    }
}
