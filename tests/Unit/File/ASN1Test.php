<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2014-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\File;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Crypt\{DH, DSA, PublicKeyLoader, RSA};
use phpseclib4\Crypt\DSA\Formats\Signature\ASN1 as DSASignature;
use phpseclib4\Crypt\EC\Formats\Signature\ASN1 as ECSignature;
use phpseclib4\Exception\NoKeyLoadedException;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Constructed;
use phpseclib4\File\ASN1\MalformedData;
use phpseclib4\File\ASN1\Maps\DSAPublicKey;
use phpseclib4\File\ASN1\Maps\Name;
use phpseclib4\File\ASN1\Types\BitString;
use phpseclib4\File\ASN1\Types\Integer;
use phpseclib4\File\ASN1\Maps;
use phpseclib4\Common\Functions\Arrays;
use phpseclib4\File\X509;
use phpseclib4\File\ASN1\Element;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\File\ASN1\Types\ExplicitNull;
use phpseclib4\File\ASN1\Types\GraphicString;
use phpseclib4\File\ASN1\Types\BMPString;
use phpseclib4\File\ASN1\Types\IA5String;
use phpseclib4\File\ASN1\Types\UniversalString;
use phpseclib4\File\ASN1\Types\UTF8String;
use phpseclib4\File\ASN1\Types\GeneralizedTime;
use phpseclib4\File\ASN1\Types\UTCTime;
use phpseclib4\File\ASN1\Types\Choice;
use phpseclib4\Exception\ExcessivelyDeepDataException;
use phpseclib4\File\ASN1\Types\OctetString;
use phpseclib4\File\ASN1\Types\Boolean;
use phpseclib4\File\CMS\{CompressedData, DigestedData, EncryptedData, SignedData};
use phpseclib4\File\CMS\EnvelopedData\{KEKRecipient, KeyAgreeRecipient, KeyTransRecipient, PasswordRecipient};
use phpseclib4\File\CMS\EnvelopedData\KeyAgreeRecipient\EncryptedKey;
use phpseclib4\File\CMS\SignedData\Signer;
use phpseclib4\File\{CRL, CSR, PFX, SPKAC};
use phpseclib4\Tests\PhpseclibTestCase;

use function base64_decode;
use function basename;
use function bin2hex;
use function chr;
use function defined;
use function glob;
use function hex2bin;
use function implode;
use function ltrim;
use function memory_get_usage;
use function ord;
use function pack;
use function property_exists;
use function restore_error_handler;
use function scandir;
use function set_error_handler;
use function str_repeat;
use function strlen;
use function substr;

final class ASN1Test extends PhpseclibTestCase
{
    public function testEncodeTimeValuesInGMTWithoutMutatingSource(): void
    {
        foreach (
            [
                new \DateTime('2026-01-01T12:00:00+02:00'),
                new \DateTimeImmutable('2026-01-01T12:00:00+02:00'),
            ] as $date
        ) {
            $this->assertSame(
                hex2bin('180f32303236303130313130303030305a'),
                ASN1::encodeDER($date, ['type' => ASN1::TYPE_GENERALIZED_TIME])
            );
            $this->assertSame(
                hex2bin('170d3236303130313130303030305a'),
                ASN1::encodeDER($date, ['type' => ASN1::TYPE_UTC_TIME])
            );
            $this->assertSame('+02:00', $date->format('P'));
        }
    }

    /**
     * on older versions of ASN1 this would yield a PHP Warning
     */
    #[Group('github275')]
    public function testAnyString(): void
    {
        $KDC_REP = [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'pvno' => [
                    'constant' => 0,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY, ],
                'msg-type' => [
                    'constant' => 1,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY, ],
                'padata' => [
                    'constant' => 2,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY, ],
                'crealm' => [
                    'constant' => 3,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY, ],
                'cname' => [
                    'constant' => 4,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY, ],
                'ticket' => [
                    'constant' => 5,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY, ],
                'enc-part' => [
                    'constant' => 6,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY, ],
            ],
        ];

        $AS_REP = [
            'class'    => ASN1::CLASS_APPLICATION,
            'cast'     => 11,
            'optional' => true,
            'explicit' => true,
        ] + $KDC_REP;

        $str = 'a4IC3jCCAtqgAwIBBaEDAgELoi8wLTAroQMCAROiJAQiMCAwHqADAgEXoRcbFUNSRUFUVUlUWS5ORVR0ZXN0dXNlcqMPGw' .
               '1DUkVBVFVJVFkuTkVUpBUwE6ADAgEBoQwwChsIdGVzdHVzZXKlggFOYYIBSjCCAUagAwIBBaEPGw1DUkVBVFVJVFkuTkVU' .
               'oiIwIKADAgECoRkwFxsGa3JidGd0Gw1DUkVBVFVJVFkuTkVUo4IBCDCCAQSgAwIBF6EDAgEBooH3BIH0AQlxgm/j4z74Ki' .
               'GsJJnROhh8JAiN7pdvlnkxCYKdG6UgdfK/K0NZ+yz+Xg4kgFO1cQ4XYT4Fm3MTmOHzlFmbzlVkUqBI/RnWA9YTREC9Q7Mf' .
               'PPYfRxRG/C6FlahxHCOKj9GUj7bXg7Oq3Sm+QsKTS2bZT05biNf1s7tPCkdIOO0AAd7hvTCpTNAKl+OLN4cpA6pwwk5c3h' .
               '58Ce5/Uri5yBmrfwgkCD5AJUAI/WH56SEEvpifLc6C96w/7y2krAiZm5PyEO0HVhTzUjKGSHoSMb+Z3HI/ul+G9z0Z4qDu' .
               'NjvgP0jKdrKiwWN00NjpiQ0byZd4y6aCASEwggEdoAMCAReiggEUBIIBEHyi8DIbdcfw2DpniBJ3Sh8dDaEbQx+gWx3omC' .
               'TBEyts4sQGTwgQcqkWfeer8M+SkZs/GGZq2YYkyeF+9b6TxlYuX145NuB3KcyzaS7VNrX37E5nGgG8K6r5gTFOhLCqsjjv' .
               'gPXXqLeJo5D1nV+c8BPIEVsu/bbBPgSqpDwUs2mX1WkEg5vfb7kZMC8+LHiRy+sItvIiTtxxEsQ/GEF/ono3hZrEnDa/C+' .
               '4P3wep6uNMLnLzXJmUaAMaopjE+MOcai/t6T9Vg4pERF5Waqwg5ibAbVGK19HuS4LiKiaY3JsyYBuNkEDwiqM7i1Ekw3V+' .
               '+zoEIxqgXjGgPdrWkzU/H6rnXiqMtiZZqUXwWY0zkCmy';

        $decoded = ASN1::decodeBER(base64_decode($str));
        $result = ASN1::mapConstructed($decoded, $AS_REP)->toArray();

        $this->assertSame('CREATUITY.NET', (string) $result['crealm']);
    }

    /**
     * on older versions of \phpseclib3\File\ASN1 this would produce a null instead of an array
     */
    #[Group('github275')]
    public function testIncorrectString(): void
    {
        $PA_DATA = [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'padata-type' => [
                    'constant' => 1,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_INTEGER,
                ],
                'padata-value' => [
                    'constant' => 2,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_OCTET_STRING,
                ],
            ],
        ];

        $PrincipalName = [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'name-type' => [
                    'constant' => 0,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_INTEGER,
                ],
                'name-string' => [
                    'constant' => 1,
                    'optional' => true,
                    'explicit' => true,
                    'min' => 0,
                    'max' => -1,
                    'type' => ASN1::TYPE_SEQUENCE,
                    'children' => ['type' => ASN1::TYPE_IA5_STRING], // should be ASN1::TYPE_GENERAL_STRING
                ],
            ],
        ];

        $Ticket = [
            'class'    => ASN1::CLASS_APPLICATION,
            'cast'     => 1,
            'optional' => true,
            'explicit' => true,
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'tkt-vno' => [
                    'constant' => 0,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_INTEGER,
                ],
                'realm' => [
                    'constant' => 1,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY,
                ],
                'sname' => [
                    'constant' => 2,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY,
                ],
                'enc-part' => [
                    'constant' => 3,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY,
                ],
            ],
        ];

        $KDC_REP = [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'pvno' => [
                    'constant' => 0,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_INTEGER, ],
                'msg-type' => [
                     'constant' => 1,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_INTEGER, ],
                'padata' => [
                    'constant' => 2,
                    'optional' => true,
                    'explicit' => true,
                    'min' => 0,
                    'max' => -1,
                    'type' => ASN1::TYPE_SEQUENCE,
                    'children' => $PA_DATA, ],
                'crealm' => [
                    'constant' => 3,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_OCTET_STRING, ],
                'cname' => [
                    'constant' => 4,
                    'optional' => true,
                    'explicit' => true, ] + $PrincipalName,
                'ticket' => [
                    'constant' => 5,
                    'optional' => true,
                    'implicit' => true,
                    'min' => 0,
                    'max' => 1,
                    'type' => ASN1::TYPE_SEQUENCE,
                    'children' => $Ticket, ],
                'enc-part' => [
                    'constant' => 6,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_ANY, ],
            ],
        ];

        $AS_REP = [
            'class'    => ASN1::CLASS_APPLICATION,
            'cast'     => 11,
            'optional' => true,
            'explicit' => true,
        ] + $KDC_REP;

        $str = 'a4IC3jCCAtqgAwIBBaEDAgELoi8wLTAroQMCAROiJAQiMCAwHqADAgEXoRcbFUNSRUFUVUlUWS5ORVR0ZXN0dXNlcqMPGw' .
               '1DUkVBVFVJVFkuTkVUpBUwE6ADAgEBoQwwChsIdGVzdHVzZXKlggFOYYIBSjCCAUagAwIBBaEPGw1DUkVBVFVJVFkuTkVU' .
               'oiIwIKADAgECoRkwFxsGa3JidGd0Gw1DUkVBVFVJVFkuTkVUo4IBCDCCAQSgAwIBF6EDAgEBooH3BIH0AQlxgm/j4z74Ki' .
               'GsJJnROhh8JAiN7pdvlnkxCYKdG6UgdfK/K0NZ+yz+Xg4kgFO1cQ4XYT4Fm3MTmOHzlFmbzlVkUqBI/RnWA9YTREC9Q7Mf' .
               'PPYfRxRG/C6FlahxHCOKj9GUj7bXg7Oq3Sm+QsKTS2bZT05biNf1s7tPCkdIOO0AAd7hvTCpTNAKl+OLN4cpA6pwwk5c3h' .
               '58Ce5/Uri5yBmrfwgkCD5AJUAI/WH56SEEvpifLc6C96w/7y2krAiZm5PyEO0HVhTzUjKGSHoSMb+Z3HI/ul+G9z0Z4qDu' .
               'NjvgP0jKdrKiwWN00NjpiQ0byZd4y6aCASEwggEdoAMCAReiggEUBIIBEHyi8DIbdcfw2DpniBJ3Sh8dDaEbQx+gWx3omC' .
               'TBEyts4sQGTwgQcqkWfeer8M+SkZs/GGZq2YYkyeF+9b6TxlYuX145NuB3KcyzaS7VNrX37E5nGgG8K6r5gTFOhLCqsjjv' .
               'gPXXqLeJo5D1nV+c8BPIEVsu/bbBPgSqpDwUs2mX1WkEg5vfb7kZMC8+LHiRy+sItvIiTtxxEsQ/GEF/ono3hZrEnDa/C+' .
               '4P3wep6uNMLnLzXJmUaAMaopjE+MOcai/t6T9Vg4pERF5Waqwg5ibAbVGK19HuS4LiKiaY3JsyYBuNkEDwiqM7i1Ekw3V+' .
               '+zoEIxqgXjGgPdrWkzU/H6rnXiqMtiZZqUXwWY0zkCmy';

        // crealm is supposed to be an OCTET STRING, per the definition, however, in the DER, it's a
        // GENERAL STRING so phpseclib v4 can't find it. phpseclib v3 doesn't mind it, however, because
        // v3 (apparently) doesn't do type checks on explicitly optional parameters

        ASN1::enableBlobsOnBadDecodes();

        $decoded = ASN1::decodeBER(base64_decode($str));
        $result = ASN1::mapConstructed($decoded, $AS_REP)->toArray();

        $this->assertCount(3, $result);

        ASN1::disableBlobsOnBadDecodes();
    }

    public function testMaps(): void
    {
        $files = scandir(__DIR__ . '/../../../phpseclib/File/ASN1/Maps');
        $this->assertNotEmpty($files);
        foreach ($files as $file) {
            if ($file === '.' || $file === '..') {
                continue;
            }
            $this->assertTrue(defined('phpseclib4\\File\\ASN1\\Maps\\' . basename($file, '.php') . '::MAP'));
        }
    }

    public function testApplicationTag(): void
    {
        $map = [
            'type'     => ASN1::TYPE_SEQUENCE,
            'children' => [
                // technically, default implies optional, but we'll define it as being optional, none-the-less, just to
                // reinforce that fact
                'version'             => [
                    // if class isn't present it's assumed to be ASN1::CLASS_UNIVERSAL or
                    // (if constant is present) ASN1::CLASS_CONTEXT_SPECIFIC
                    'class'    => ASN1::CLASS_APPLICATION,
                    'cast'     => 2,
                    'optional' => true,
                    'explicit' => true,
                    'default'  => 'v1',
                    'type'     => ASN1::TYPE_INTEGER,
                    'mapping' => ['v1', 'v2', 'v3'],
                ],
            ],
        ];

        $data = ['version' => 'v3'];

        $str = ASN1::encodeDER($data, $map);

        $decoded = ASN1::decodeBER($str);
        $arr = ASN1::map($decoded, $map);

        $this->assertEquals('v3', $arr['version']);
    }

    public function testBigApplicationTag(): void
    {
        $map = [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'demo' => [
                    'constant' => PHP_INT_MAX,
                    'optional' => true,
                    'explicit' => true,
                    'default' => 'v1',
                    'type' => ASN1::TYPE_INTEGER,
                    'mapping' => ['v1', 'v2', 'v3'],
                ],
            ],
        ];

        $data = ['demo' => 'v3'];

        $str = ASN1::encodeDER($data, $map);

        $decoded = ASN1::decodeBER($str);
        $arr = ASN1::map($decoded, $map);

        $this->assertEquals('v3', $arr['demo']);
    }

    #[Group('github1367')]
    public function testOIDs(): void
    {
        // from the example in 8.19.5 in the following:
        // https://www.itu.int/ITU-T/studygroups/com17/languages/X.690-0207.pdf#page=22
        $orig = pack('H*', '813403');
        $new = ASN1::decodeOID($orig);
        $this->assertEquals('2.100.3', $new);
        $this->assertSame($orig, ASN1::encodeOID("$new"));

        // UUID OID from the following:
        // https://healthcaresecprivacy.blogspot.com/2011/02/creating-and-using-unique-id-uuid-oid.html
        $orig = '2.25.329800735698586629295641978511506172918';
        $new = ASN1::encodeOID($orig);
        $this->assertSame(pack('H*', '6983f09da7ebcfdee0c7a1a7b2c0948cc8f9d776'), $new);
        $this->assertEquals($orig, ASN1::decodeOID("$new"));
    }

    /**
     * @return list<array{string, string}>
     */
    public static function oidEncodings(): array
    {
        return [
            ['0.0', '00'],
            ['0.39.0', '2700'],
            ['1.39.127.128', '4f7f8100'],
            ['2.47.16383.16384', '7fff7f818000'],
            ['2.48', '8100'],
            ['1.2.840.113549.9.9.9', '2a864886f70d090909'],
            // around the largest 32-bit integer
            ['2.2147483647', '888080804f'],
            ['1.3.999999999', '2b83dceb937f'],
            ['1.3.1000000000', '2b83dceb9400'],
            ['1.3.2147483647.2147483648', '2b87ffffff7f8880808000'],
            // around the largest 64-bit integer
            ['1.3.72057594037927935.72057594037927936', '2bffffffffffffff7f818080808080808000'],
            ['1.3.999999999999999999', '2b8df0add6babb8fff7f'],
            ['1.3.9223372036854775807', '2bffffffffffffffff7f'],
            ['1.3.9223372036854775808', '2b81808080808080808000'],
        ];
    }

    #[DataProvider('oidEncodings')]
    public function testOIDEncodings(string $oid, string $encoded): void
    {
        $this->assertSame($encoded, bin2hex(ASN1::encodeOID($oid)));
        $this->assertSame($oid, (string) ASN1::decodeOID(hex2bin($encoded)));
    }

    public function testOIDWithANegativeArc(): void
    {
        $this->expectException(\RuntimeException::class);

        ASN1::encodeOID('1.2.-5');
    }

    #[Group('github1388')]
    public function testExplicitImplicitDate(): void
    {
        $map = [
            'type'     => ASN1::TYPE_SEQUENCE,
            'children' => [
                'notBefore' => [
                                             'constant' => 0,
                                             'optional' => true,
                                             'implicit' => true,
                                             'type' => ASN1::TYPE_GENERALIZED_TIME, ],
                'notAfter'  => [
                                             'constant' => 1,
                                             'optional' => true,
                                             'implicit' => true,
                                             'type' => ASN1::TYPE_GENERALIZED_TIME, ],
            ],
        ];

        $a = pack('H*', '3026a011180f32303137303432313039303535305aa111180f32303138303432313230353935395a');
        $a = ASN1::decodeBER($a);
        $a = ASN1::mapConstructed($a, $map);

        $this->assertSame(['notBefore', 'notAfter'], $a->keys());
    }

    /**
     * @return list<array{string, array<string, mixed>, ?string, ?string}>
     */
    public static function badDecodes(): array
    {
        $bad = [];

        // the following are from CVE-2021-30130
        // see #1635 and https://dl.acm.org/doi/pdf/10.1145/3460120.3485382

        // in phpseclib 3.0 and earlier the following two were in the testNullGarbage() unit test
        $bad[] = [
            '3080305c0609608648016503040201054f8888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888804207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca9',
            Maps\DigestInfo::MAP,
            'digestAlgorithm',
            'parameters',
        ];
        $bad[] = [
            '3080307f0609608648016503040201057288888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888804207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca90000',
            Maps\DigestInfo::MAP,
            'digestAlgorithm',
            'parameters',
        ];
        // in phpseclib 3.0 and earlier the following two were in the testOIDGarbage() unit test
        $bad[] = [
            '3080305c065860864801650304020188888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888050004207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca9',
            Maps\DigestInfo::MAP,
            'digestAlgorithm',
            'algorithm',
        ];
        $bad[] = [
            '3080307f067d608648016503040201888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888804207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca9',
            Maps\DigestInfo::MAP,
            'digestAlgorithm',
            'algorithm',
        ];
        // in phpseclib 3.0 and earlier the following four were in the testConstructedMismatch() unit test
        $bad[] = [
            '1031300d0609608648016503040201050004207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca9',
            Maps\DigestInfo::MAP,
            null,
            null,
        ];
        $bad[] = [
            '3031100d0609608648016503040201050004207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca9',
            Maps\DigestInfo::MAP,
            null,
            'digestAlgorithm',
        ];
        $bad[] = [
            '3031300d2609608648016503040201050004207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca9',
            Maps\DigestInfo::MAP,
            'digestAlgorithm',
            'algorithm',
        ];
        $bad[] = [
            '3031300d06096086480165030402012d0004207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca9',
            Maps\DigestInfo::MAP,
            'digestAlgorithm',
            'parameters',
        ];
        // in phpseclib 3.0 and earlier the following two were in the testBadTagSecondOctet() unit test
        $bad[] = [
            '3033300f1f808080060960864801650304020104207509e5bda0c762d2bac7f90d758b5b2263fa01ccbc542ab5e3df163be08e6ca9',
            Maps\DigestInfo::MAP,
            'digestAlgorithm',
            'algorithm',
        ];
        return $bad;
    }

    /**
     * Test that an exception is thrown on bad decodes
     *
     * @param array<string, mixed> $map
     */
    #[DataProvider('badDecodes')]
    public function testExceptionsOnBadDecodes(string $data, array $map, ?string $path, ?string $key): void
    {
        $this->expectException(\Exception::class);
        $decoded = ASN1::decodeBER(pack('H*', $data));
        ASN1::mapConstructed($decoded, $map)->toArray();
    }

    /**
     * Test that MalformedData is returned when exceptions are disabled
     *
     * @param array<string, mixed> $map
     */
    #[DataProvider('badDecodes')]
    public function testBlobsOnBadDecodes(string $data, array $map, ?string $path, ?string $key): void
    {
        ASN1::enableBlobsOnBadDecodes();
        $decoded = ASN1::decodeBER(pack('H*', $data));
        $result = ASN1::map($decoded, $map);
        if ($result instanceof Constructed) {
            $result = $result->toArray();
            if (isset($path)) {
                $result = Arrays::subArray($result, $path);
            }
            $result = $result[$key];
        }
        ASN1::disableBlobsOnBadDecodes();
        $this->assertInstanceOf(MalformedData::class, $result);
    }

    public function testBlobsOnBadDecodesIntegerWithNamedValues(): void
    {
        ASN1::enableBlobsOnBadDecodes();
        try {
            // an INTEGER with the constructed bit set
            $result = ASN1::map(ASN1::decodeBER("\x22\x00"), ['type' => ASN1::TYPE_INTEGER, 'mapping' => ['v1', 'v2']]);
        } finally {
            ASN1::disableBlobsOnBadDecodes();
        }
        $this->assertInstanceOf(MalformedData::class, $result);
    }

    /**
     * @return array<string, array{\Closure}>
     */
    public static function malformedSequenceLoaders(): array
    {
        // a SEQUENCE without the constructed bit set
        $bad = "\x10\x00";
        // ContentInfo SEQUENCE whose content is $bad
        $cms = static fn(string $oid): string => ASN1::encodeDER(['contentType' => $oid, 'content' => new Element($bad)], Maps\ContentInfo::MAP);
        // PFX whose AuthenticatedSafe has id-data SafeContents that are $bad
        $pfx = static function () use ($bad): string {
            $safe = ASN1::encodeDER([['contentType' => '1.2.840.113549.1.7.1', 'content' => new OctetString($bad)]], Maps\AuthenticatedSafe::MAP);
            return ASN1::encodeDER(['version' => 'v3', 'authSafe' => ['contentType' => '1.2.840.113549.1.7.1', 'content' => new OctetString($safe)]], Maps\PFX::MAP);
        };
        return [
            'X509' => [static fn(): X509 => X509::load($bad, ASN1::FORMAT_DER)],
            'CSR' => [static fn(): CSR => CSR::load($bad, ASN1::FORMAT_DER)],
            'CRL' => [static fn(): CRL => CRL::load($bad, ASN1::FORMAT_DER)],
            'SPKAC' => [static fn(): SPKAC => SPKAC::load($bad, ASN1::FORMAT_DER)],
            'KEKRecipient' => [static fn(): KEKRecipient => KEKRecipient::load($bad)],
            'KeyAgreeRecipient' => [static fn(): KeyAgreeRecipient => KeyAgreeRecipient::load($bad)],
            'EncryptedKey' => [static fn(): EncryptedKey => EncryptedKey::load($bad)],
            'KeyTransRecipient' => [static fn(): KeyTransRecipient => KeyTransRecipient::load($bad)],
            'PasswordRecipient' => [static fn(): PasswordRecipient => PasswordRecipient::load($bad)],
            'Signer' => [static fn(): Signer => Signer::load($bad)],
            'SignedData' => [static fn(): SignedData => SignedData::load($bad)],
            'SignedData content' => [static fn(): SignedData => SignedData::load($cms('1.2.840.113549.1.7.2'))],
            'DigestedData content' => [static fn(): DigestedData => DigestedData::load($cms('1.2.840.113549.1.7.5'))],
            'CompressedData content' => [static fn(): CompressedData => CompressedData::load($cms('1.2.840.113549.1.9.16.1.9'))],
            'EncryptedData content' => [static fn(): EncryptedData => EncryptedData::load($cms('1.2.840.113549.1.7.6'))],
            'EnvelopedData content' => [static fn(): EncryptedData => EncryptedData::load($cms('1.2.840.113549.1.7.3'))],
            'PFX' => [static fn(): PFX => PFX::load($bad)],
            'PFX SafeContents' => [static fn(): PFX => PFX::load($pfx())],
            'DH PKCS1' => [static fn(): DH => DH::loadFormat('PKCS1', $bad)],
            'DSA PKCS1' => [static fn(): DSA => DSA::loadFormat('PKCS1', $bad)],
            'RSA PKCS1' => [static fn(): RSA => RSA::loadFormat('PKCS1', $bad)],
            'RSA PKCS8' => [static fn(): RSA => RSA::loadFormat('PKCS8', $bad)],
            'DSA signature' => [static fn(): array => DSASignature::load($bad)],
            'EC signature' => [static fn(): array => ECSignature::load($bad)],
        ];
    }

    /**
     * Blobs are useful for malformed elements inside of otherwise valid structures but not for malformed structures
     */
    #[DataProvider('malformedSequenceLoaders')]
    public function testBlobsOnBadDecodesMalformedSequence(\Closure $load): void
    {
        ASN1::enableBlobsOnBadDecodes();
        $this->expectException(UnexpectedValueException::class);
        try {
            $load();
        } finally {
            ASN1::disableBlobsOnBadDecodes();
        }
    }

    /**
     * @return array<string, array{int}>
     */
    public static function nonChoiceMappings(): array
    {
        return [
            'ANY' => [ASN1::TYPE_ANY],
            'UTF8String' => [ASN1::TYPE_UTF8_STRING],
        ];
    }

    #[DataProvider('nonChoiceMappings')]
    public function testEncodeChoiceWithoutChoiceMapping(int $type): void
    {
        $this->expectException(UnexpectedValueException::class);
        ASN1::encodeDER(new Choice('utf8String', new UTF8String('x')), ['type' => $type]);
    }

    public function testBlobsOnBadDecodesMissingRequiredSetChildThrowsControlledException(): void
    {
        $map = [
            'type' => ASN1::TYPE_SET,
            'children' => [
                'value' => ['type' => ASN1::TYPE_INTEGER],
            ],
        ];

        ASN1::enableBlobsOnBadDecodes();
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Unable to find a matching element for value in the SET');

        try {
            $result = ASN1::map(ASN1::decodeBER("\x31\x00"), $map);
            $this->assertInstanceOf(Constructed::class, $result);
            $result->toArray();
        } finally {
            ASN1::disableBlobsOnBadDecodes();
        }
    }

    public function testBlobsOnBadDecodesRequiredSetChild(): void
    {
        $map = [
            'type' => ASN1::TYPE_SET,
            'children' => [
                'value' => ['type' => ASN1::TYPE_INTEGER],
            ],
        ];

        ASN1::enableBlobsOnBadDecodes();
        try {
            $constructed = ASN1::map(ASN1::decodeBER("\x31\x03\x02\x01\x05"), $map);
            $this->assertInstanceOf(Constructed::class, $constructed);
            $result = $constructed->toArray();
        } finally {
            ASN1::disableBlobsOnBadDecodes();
        }

        $this->assertSame('5', (string) $result['value']);
    }

    public function testDescendantRulesAreNotAssignedToPrimitiveValues(): void
    {
        $map = [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'value' => ['type' => ASN1::TYPE_INTEGER],
            ],
        ];
        $deprecations = [];
        set_error_handler(static function (int $severity, string $message) use (&$deprecations): bool {
            if ($severity === E_DEPRECATED) {
                $deprecations[] = $message;
                return true;
            }
            return false;
        });

        try {
            $constructed = ASN1::map(
                ASN1::decodeBER(hex2bin('3003020105')),
                $map,
                ['value' => ['nested' => []]]
            );
            $this->assertInstanceOf(Constructed::class, $constructed);
            $this->expectException(UnexpectedValueException::class);
            $value = $constructed['value'];
        } finally {
            restore_error_handler();
        }

        $this->assertFalse(property_exists($value, 'rules'));
        $this->assertSame([], $deprecations);
    }

    public function testBlobsOnBadDecodesMissingOptionalSetChild(): void
    {
        $map = [
            'type' => ASN1::TYPE_SET,
            'children' => [
                'value' => [
                    'optional' => true,
                    'type' => ASN1::TYPE_INTEGER,
                ],
            ],
        ];

        ASN1::enableBlobsOnBadDecodes();
        try {
            $constructed = ASN1::map(ASN1::decodeBER("\x31\x00"), $map);
            $this->assertInstanceOf(Constructed::class, $constructed);
            $result = $constructed->toArray();
        } finally {
            ASN1::disableBlobsOnBadDecodes();
        }

        $this->assertSame([], $result);
    }

    public function testStrictModeMissingRequiredSetChildThrowsSchemaException(): void
    {
        $map = [
            'type' => ASN1::TYPE_SET,
            'children' => [
                'value' => ['type' => ASN1::TYPE_INTEGER],
            ],
        ];

        ASN1::disableBlobsOnBadDecodes();
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Unable to find a matching element for value in the SET');

        $result = ASN1::map(ASN1::decodeBER("\x31\x00"), $map);
        $this->assertInstanceOf(Constructed::class, $result);
        $result->toArray();
    }

    #[Group('github2104')]
    public function testBadBigInteger(): void
    {
        $this->expectException(\Exception::class);
        $key = pack('H*', 'a309486df62e19383a7faecd02423d44fb28773f36403f8a5e3c45f62549c855');
        $decoded = ASN1::decodeBER($key);
        // the data is constructed, so even the INTEGER map gives a Constructed, and toArray() is what finds the mismatch
        ASN1::mapConstructed($decoded, DSAPublicKey::MAP)->toArray();
    }

    public function testChoiceDecode(): void
    {
        $encoded = hex2bin('305d310c300a060355040b13037a7a7a310c300a060355040b0c03787878313f303d060355041030360c0d6a696d2077696767696e746f6e0c1333303031206573706572616e7a612078696e670c1061757374696e2c207478203738373538');
        $decoded = ASN1::decodeBER($encoded);
        $this->assertIsArray(ASN1::map($decoded, Name::MAP)['rdnSequence']->toArray());
    }

    private function encLen(int $n): string
    {
        if ($n <= 0x7f) {
            return chr($n);
        }
        $t = ltrim(pack('N', $n), "\x00");
        return chr(0x80 | strlen($t)) . $t;
    }

    public function testIndefiniteLength(): void
    {
        $N = 1000; // recursion depth (default is 128)
        $body = str_repeat("\x30\x80", $N); // N nested indefinite-length SEQUENCE headers
        $payload = "\x30" . self::encLen(strlen($body)) . $body;

        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load($payload);
    }

    public function testMiscFunctions(): void
    {
        $cert = '-----BEGIN CERTIFICATE-----
MIICADCCAWmgAwIBAgIUJXQulcz5xkTam8UGC/yn6iVaiWwwDQYJKoZIhvcNAQEF
BQAwHDEaMBgGA1UECgwRcGhwc2VjbGliIGRlbW8gQ0EwHhcNMTgwMTIxMTc0NzM0
WhcNMTkwMTIxMTc0NzM0WjAcMRowGAYDVQQKDBFwaHBzZWNsaWIgZGVtbyBDQTCB
nzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAqSrTRQXbUXfHhXKuy+0cb5HnlBXH
OEA2OqywyVKTxqdai/S+6ZfqytC+ukxkrPsGUzOGsAz9ne+R2Rtv/Szl+V8uKAG+
2ktj4iw0JlWvNbdbAONm7N1AcWpPcOI3I+tt4HrAxunTdbBaalavf2eCTpzybtT1
88HLo97eyeUCxUsCAwEAAaM/MD0wCwYDVR0PBAQDAgEGMA8GA1UdEwEB/wQFMAMB
Af8wHQYDVR0OBBYEFCS1BJ12nN8ObQWE4OgOOSH9DxTRMA0GCSqGSIb3DQEBBQUA
A4GBAHkSnlJnlkwDEUcENKWFZpfNgZu9HUvEuLDVOnhvsdd2MDr8EbVbgMHYNWnV
+ZOS/dqbuCd9Vd27JsBC2YHklaq9/V5zMbrEBiMLo5P5WL9qrz0qbmK/aruP+VX7
cKVMm1WnOQd4aQgCvzv2r7/gsdX++496vRpBMTfwa1qLBjG6
-----END CERTIFICATE-----';
        $x509 = X509::load($cert);
        $this->assertSame(ASN1::TYPE_SEQUENCE, $x509['tbsCertificate']->getTag());
        $this->assertSame($x509['tbsCertificate']->keys()[0], $x509['tbsCertificate']->firstKey());
    }

    public function testBitstringToArray(): void
    {
        $x509 = X509::load('-----BEGIN CERTIFICATE-----
MIICADCCAWmgAwIBAgIUJXQulcz5xkTam8UGC/yn6iVaiWwwDQYJKoZIhvcNAQEF
BQAwHDEaMBgGA1UECgwRcGhwc2VjbGliIGRlbW8gQ0EwHhcNMTgwMTIxMTc0NzM0
WhcNMTkwMTIxMTc0NzM0WjAcMRowGAYDVQQKDBFwaHBzZWNsaWIgZGVtbyBDQTCB
nzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAqSrTRQXbUXfHhXKuy+0cb5HnlBXH
OEA2OqywyVKTxqdai/S+6ZfqytC+ukxkrPsGUzOGsAz9ne+R2Rtv/Szl+V8uKAG+
2ktj4iw0JlWvNbdbAONm7N1AcWpPcOI3I+tt4HrAxunTdbBaalavf2eCTpzybtT1
88HLo97eyeUCxUsCAwEAAaM/MD0wCwYDVR0PBAQDAgEGMA8GA1UdEwEB/wQFMAMB
Af8wHQYDVR0OBBYEFCS1BJ12nN8ObQWE4OgOOSH9DxTRMA0GCSqGSIb3DQEBBQUA
A4GBAHkSnlJnlkwDEUcENKWFZpfNgZu9HUvEuLDVOnhvsdd2MDr8EbVbgMHYNWnV
+ZOS/dqbuCd9Vd27JsBC2YHklaq9/V5zMbrEBiMLo5P5WL9qrz0qbmK/aruP+VX7
cKVMm1WnOQd4aQgCvzv2r7/gsdX++496vRpBMTfwa1qLBjG6
-----END CERTIFICATE-----');
        $keyUsage = $x509->getExtension('id-ce-keyUsage')['extnValue'];
        $this->assertInstanceOf(BitString::class, $keyUsage);
        $this->assertSame(['cRLSign', 'keyCertSign'], $keyUsage->toArray());
    }

    /**
     * a CHOICE that is itself tagged is identified by its own context tag - not by
     * its alternatives. sibling children whose CHOICE definitions are identical
     * (eg. issuerLogo [1] / subjectLogo [2] in RFC 9399's LogotypeExtn) can only be
     * told apart that way. previously the tag was ignored and the first child won.
     */
    #[Group('github2158')]
    public function testTaggedChoiceUsesItsOwnTag(): void
    {
        $inner = [
            'type' => ASN1::TYPE_CHOICE,
            'children' => [
                'alpha' => [
                    'constant' => 0,
                    'optional' => true,
                    'implicit' => true,
                    'type' => ASN1::TYPE_SEQUENCE,
                    'children' => ['n' => ['type' => ASN1::TYPE_INTEGER]],
                ],
                'beta' => [
                    'constant' => 1,
                    'optional' => true,
                    'implicit' => true,
                    'type' => ASN1::TYPE_SEQUENCE,
                    'children' => ['n' => ['type' => ASN1::TYPE_INTEGER]],
                ],
            ],
        ];
        $map = [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'first' => ['constant' => 1, 'optional' => true, 'explicit' => true] + $inner,
                'second' => ['constant' => 2, 'optional' => true, 'explicit' => true] + $inner,
            ],
        ];

        // SEQUENCE { [2] EXPLICIT { [0] IMPLICIT SEQUENCE { INTEGER 5 } } }
        $result = ASN1::mapConstructed(ASN1::decodeBER("\x30\x07\xa2\x05\xa0\x03\x02\x01\x05"), $map);

        $this->assertSame(['second'], $result->keys());
        $this->assertSame('alpha', $result['second']->index);
        $this->assertSame('5', (string) $result['second']['alpha']['n']);

        // ...and the [1] sibling still resolves to itself
        $result = ASN1::mapConstructed(ASN1::decodeBER("\x30\x07\xa1\x05\xa0\x03\x02\x01\x05"), $map);

        $this->assertSame(['first'], $result->keys());
    }

    /**
     * this would previously yield a PHP Warning, as the CHOICE alternatives were
     * compared against a context tag that isn't there
     */
    #[Group('github2158')]
    public function testTaggedChoiceWithUntaggedAlternative(): void
    {
        $map = [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'only' => [
                    'constant' => 2,
                    'optional' => true,
                    'explicit' => true,
                    'type' => ASN1::TYPE_CHOICE,
                    'children' => [
                        // the tagged alternative comes first on purpose
                        'tagged' => [
                            'constant' => 1,
                            'optional' => true,
                            'implicit' => true,
                            'type' => ASN1::TYPE_SEQUENCE,
                            'children' => ['n' => ['type' => ASN1::TYPE_INTEGER]],
                        ],
                        'untagged' => [
                            'type' => ASN1::TYPE_SEQUENCE,
                            'children' => ['n' => ['type' => ASN1::TYPE_INTEGER]],
                        ],
                    ],
                ],
            ],
        ];

        // SEQUENCE { [2] EXPLICIT { SEQUENCE { INTEGER 5 } } }
        $result = ASN1::map(ASN1::decodeBER("\x30\x07\xa2\x05\x30\x03\x02\x01\x05"), $map);

        $this->assertSame('untagged', $result['only']->index);
    }

    public function testExtractBERReturnsDERUnchanged(): void
    {
        // the OCTET STRING ends in bytes that look like a PEM footer
        $der = "\x30\x07\x04\x05x\n-a-";
        $this->assertSame($der, ASN1::extractBER($der));
        $this->assertSame("$der\n", ASN1::extractBER("$der\n"));
    }

    #[Group('github2178')]
    public function testTSTInfo(): void
    {
        $sample = ASN1::extractBER('MIIBRwIBAQYKKoF6AVYFAQIBATAxMA0GCWCGSAFlAwQCAQUABCB5plhzVIW4WIGd
vxghnpXdQ8gRK2r5BrQmnKr6dyqCLQIQDjclv5ICAAABoPEGY36w4hgPMjAyNjEw
MDExOTM2MjZaMAMCAQGggdqkgdcwgdQxCzAJBgNVBAYTAkZSMQwwCgYDVQQIDANp
ZGYxFzAVBgNVBAcMDkl2cnkgU3VyIFNlaW5lMR0wGwYDVQQKDBRET0NBUE9TVEUg
Q0VSVElOT01JUzEYMBYGA1UEYQwPTlRSRlItNDMzOTk4OTAzMRcwFQYDVQQLDA4w
MDAyIDQzMzk5ODkwMzEVMBMGA1UEBRMMMjQ5NzEyS0pNOTgwMTUwMwYDVQQDDCxD
RVJUSU5PTUlTX1VOSVRFX0hPUk9EQVRBR0VfODE2MTBfMDA1MDAwMDQyMA==');

        $decoded = ASN1::decodeBER($sample);
        $result = ASN1::mapConstructed($decoded, Maps\TSTInfo::MAP)->toArray();
        $this->assertSame('1.2.250.1.86.5.1.2.1.1', (string) $result['policy']);
        $this->assertSame('id-sha256', (string) $result['messageImprint']['hashAlgorithm']['algorithm']);
    }

    private const SEQUENCE_OF_ANY = [
        'type' => ASN1::TYPE_SEQUENCE,
        'min' => 0,
        'max' => -1,
        'children' => ['type' => ASN1::TYPE_ANY],
    ];

    public function testTaggedChildMappedToAnyKeepsItsEncoding(): void
    {
        // SEQUENCE { [0] 'aa'H, INTEGER 5 }
        $m = ASN1::map(ASN1::decodeBER(hex2bin('30068001aa020105')), self::SEQUENCE_OF_ANY);
        $this->assertInstanceOf(Constructed::class, $m);
        $this->assertCount(2, $m);
        $this->assertInstanceOf(Element::class, $m[0]);
        $this->assertSame('8001aa', bin2hex($m[0]->value));
        $this->assertSame('5', (string) $m[1]);
    }

    public function testExplicitAnyIsTheInnerElementExactly(): void
    {
        // SEQUENCE { [0] EXPLICIT SEQUENCE { INTEGER 5 }, NULL }: the [0] used to come
        // back with the NULL's first two bytes appended
        $m = ASN1::map(ASN1::decodeBER(hex2bin('3009a00530030201050500')), [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => [
                'a' => ['constant' => 0, 'explicit' => true, 'type' => ASN1::TYPE_ANY],
                'b' => ['type' => ASN1::TYPE_NULL],
            ],
        ]);
        $this->assertSame('3003020105', bin2hex($m['a']->value));
    }

    public function testConstructedTaggedChildMappedToAny(): void
    {
        // SEQUENCE { [1] { INTEGER 7 }, NULL }
        $m = ASN1::map(ASN1::decodeBER(hex2bin('3007a1030201070500')), self::SEQUENCE_OF_ANY);
        $this->assertSame('a103020107', bin2hex($m[0]->value));
    }

    public function testTagNumberThatOverflowsIsRejected(): void
    {
        // high-tag-number form for 2^64 + 16, which used to wrap around to 16 (SEQUENCE)
        $this->expectException(UnexpectedValueException::class);
        ASN1::decodeTag(hex2bin('3f8280808080808080808010'));
    }

    public function testLargeTagNumber(): void
    {
        $this->assertSame(999, ASN1::decodeTag(hex2bin('bf8767'))['tag']);
        $maxTag = PHP_INT_SIZE === 8 ? '1fffffffffffffffff7f' : '1f87ffffff7f';
        $this->assertSame(PHP_INT_MAX, ASN1::decodeTag(hex2bin($maxTag))['tag']);
    }

    public function testLengthOverFourOctetsIsNotTruncated(): void
    {
        // OCTET STRING with length 2^32 + 1, which used to be read as 1
        $this->expectException(UnexpectedValueException::class);
        ASN1::decodeBER(hex2bin('0485010000000141'));
    }

    public function testLengthWithLeadingZeroOctets(): void
    {
        $this->assertSame('A', (string) ASN1::decodeBER(hex2bin('048500000000014141'))['content']);
    }

    public function testPrimitiveWithIndefiniteLengthIsRejected(): void
    {
        $this->expectException(UnexpectedValueException::class);
        ASN1::decodeBER(hex2bin('048041420000'));
    }

    public function testTaggedZeroLengthElementIsNotEndOfContents(): void
    {
        // SEQUENCE { SEQUENCE (indefinite) { [0] '', INTEGER 5 }, NULL }
        $m = ASN1::map(ASN1::decodeBER(hex2bin('300b308080000201050000' . '0500')), self::SEQUENCE_OF_ANY);
        $this->assertInstanceOf(Constructed::class, $m);
        $this->assertCount(2, $m);
        $this->assertSame('308080000201050000', bin2hex($m[0]->value));
        $this->assertInstanceOf(ExplicitNull::class, $m[1]);
    }

    public function testEndOfContentsInDefiniteLengthContent(): void
    {
        // SEQUENCE { INTEGER 1, end-of-contents, 'ffffff'H }
        $m = ASN1::map(ASN1::decodeBER(hex2bin('30080201010000ffffff')), self::SEQUENCE_OF_ANY);
        $this->assertInstanceOf(Constructed::class, $m);
        $this->expectException(UnexpectedValueException::class);
        $this->assertCount(1, $m);
    }

    public function testIndefiniteLengthSequenceOfAny(): void
    {
        $m = ASN1::map(ASN1::decodeBER(hex2bin('3080308002010100000500' . '0000')), self::SEQUENCE_OF_ANY);
        $this->assertInstanceOf(Constructed::class, $m);
        $this->assertCount(2, $m);
    }

    /** decode $inner as the only field of a SEQUENCE, of the given type */
    private static function decodeAsField(string $inner, int $type): mixed
    {
        $der = "\x30" . ASN1::encodeLength(strlen($inner)) . $inner;
        $m = ASN1::map(ASN1::decodeBER($der), [
            'type' => ASN1::TYPE_SEQUENCE,
            'children' => ['x' => ['type' => $type]],
        ]);
        return $m['x'];
    }

    private static function octetStringChunk(string $data): string
    {
        return "\x04" . ASN1::encodeLength(strlen($data)) . $data;
    }

    private static function constructedOctetString(string ...$chunks): string
    {
        $body = implode('', $chunks);
        return "\x24" . ASN1::encodeLength(strlen($body)) . $body;
    }

    /**
     * @return list<array{string}>
     */
    public static function regexMetacharacterLengths(): array
    {
        // chunk lengths whose length octet is a PCRE metacharacter or the pattern delimiter
        return [
            ['('],
            ['['],
            ['.'],
            ['*'],
            ['?'],
            ['\\'],
            ['|'],
            ['#'],
            ['{'],
            ['+'],
        ];
    }

    #[DataProvider('regexMetacharacterLengths')]
    public function testConstructedOctetStringChunkLengthIsRegexMetacharacter(string $c): void
    {
        $n = ord($c);
        $a = str_repeat('A', $n);
        $b = str_repeat('B', $n + 1);
        $this->assertSame($a . $b, (string) self::decodeAsField(self::constructedOctetString(self::octetStringChunk($a), self::octetStringChunk($b)), ASN1::TYPE_OCTET_STRING));
    }

    public function testConstructedOctetStringChunkOver65535Bytes(): void
    {
        $a = str_repeat('A', 70000);
        $this->assertSame($a . 'B', (string) self::decodeAsField(self::constructedOctetString(self::octetStringChunk($a), self::octetStringChunk('B')), ASN1::TYPE_OCTET_STRING));
    }

    public function testConstructedOctetStringIndefiniteFirstChunk(): void
    {
        $this->assertSame('A', (string) self::decodeAsField(hex2bin('2480248004014100000000'), ASN1::TYPE_OCTET_STRING));
    }

    public function testEmptyConstructedOctetString(): void
    {
        $this->assertSame('', (string) self::decodeAsField(hex2bin('2400'), ASN1::TYPE_OCTET_STRING));
    }

    public function testConstructedOctetStringEqualChunks(): void
    {
        $this->assertSame('ABCDE', (string) self::decodeAsField(hex2bin('240b' . '04024142' . '04024344' . '040145'), ASN1::TYPE_OCTET_STRING));
    }

    public function testPrivateTaggedSegmentIsRejected(): void
    {
        // a [PRIVATE 5] primitive used to pass for a BIT STRING segment (class 3 == TYPE_BIT_STRING)
        $this->expectException(UnexpectedValueException::class);
        (string) self::decodeAsField(hex2bin('2304c50200aa'), ASN1::TYPE_BIT_STRING);
    }

    public function testPrivateTaggedConstructedSegmentIsRejected(): void
    {
        $this->expectException(UnexpectedValueException::class);
        (string) self::decodeAsField(hex2bin('2306e304030200aa'), ASN1::TYPE_BIT_STRING);
    }

    public function testSegmentsAreJoinedWithoutTheirUnusedBitsOctets(): void
    {
        // segments 'aa'H (0 unused bits) and 'b0'H (4 unused bits)
        $this->assertSame('04aab0', bin2hex((string) self::decodeAsField(hex2bin('2308030200aa030204b0'), ASN1::TYPE_BIT_STRING)));
    }

    public function testConstructedBitStringNestedSegments(): void
    {
        $this->assertSame('00aabb', bin2hex((string) self::decodeAsField(hex2bin('230a030200aa2304030200bb'), ASN1::TYPE_BIT_STRING)));
    }

    public function testUnusedBitsBeforeTheLastSegmentAreRejected(): void
    {
        $this->expectException(UnexpectedValueException::class);
        (string) self::decodeAsField(hex2bin('2308030204aa030200b0'), ASN1::TYPE_BIT_STRING);
    }

    public function testOIDLeadingPaddingOctetIsRejected(): void
    {
        // used to decode as 2.-79
        $this->expectException(UnexpectedValueException::class);
        (string) ASN1::decodeBER(hex2bin('06028001'))['content'];
    }

    public function testOIDPaddingInALaterSubidentifierIsRejected(): void
    {
        $this->expectException(UnexpectedValueException::class);
        (string) ASN1::decodeBER(hex2bin('06032a8001'))['content'];
    }

    public function testEmptyOIDIsRejected(): void
    {
        $this->expectException(UnexpectedValueException::class);
        (string) ASN1::decodeBER(hex2bin('0600'))['content'];
    }

    public function testOIDWithLongFirstSubidentifier(): void
    {
        $oid = ASN1::decodeBER(hex2bin('0603813403'))['content'];
        (string) $oid;
        $this->assertSame('2.100.3', $oid->value);
    }

    public function testUniversalString(): void
    {
        $s = ASN1::decodeBER(hex2bin('1c080000004100000042'))['content'];
        $this->assertInstanceOf(UniversalString::class, $s);
        $this->assertSame('AB', $s->toUTF8String()->value);
    }

    public function testConvertLongStrings(): void
    {
        // PHP's JIT only compiles loops that run often
        $strings = [
            'toUniversalString' => new UniversalString(str_repeat("\0\0\0A\0\0\0B", 500)),
            'toBMPString' => new BMPString(str_repeat("\0A\0B", 500)),
            'toUTF8String' => new UTF8String(str_repeat('AB', 500)),
            'toIA5String' => new IA5String(str_repeat('AB', 500)),
        ];
        foreach ($strings as $in) {
            foreach ($strings as $method => $out) {
                $this->assertSame(bin2hex($out->value), bin2hex($in->$method()->value));
            }
        }
    }

    public function testConvertTwoByteUTF8(): void
    {
        $this->assertSame('00e9', bin2hex((new UTF8String("\xc3\xa9"))->toBMPString()->value));
    }

    public function testConvertThreeAndFourByteUTF8(): void
    {
        $this->assertSame('20ac', bin2hex((new UTF8String("\xe2\x82\xac"))->toBMPString()->value));
        $this->assertSame('0001f600', bin2hex((new UTF8String("\xf0\x9f\x98\x80"))->toUniversalString()->value));
    }

    public function testConvertUTF8ToUTF8(): void
    {
        $s = "caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80";
        $this->assertSame($s, (new UTF8String($s))->toUTF8String()->value);
    }

    public function testTimeOutOfRangeFieldsAreNotNormalized(): void
    {
        // UTCTime 991332235959Z (month 13, day 32) used to become 2000-02-01 23:59:59
        $this->assertInstanceOf(Element::class, ASN1::decodeBER(hex2bin('170d3939313333323233353935395a'))['content']);
    }

    public function testTimeFebruary30(): void
    {
        $this->assertInstanceOf(Element::class, ASN1::decodeBER("\x18\x0f20230230120000Z")['content']);
    }

    public function testTimeWithNonDigits(): void
    {
        $this->assertInstanceOf(Element::class, ASN1::decodeBER("\x17\x0d99 231235959Z")['content']);
    }

    public function testEmptyGeneralizedTime(): void
    {
        $this->assertInstanceOf(Element::class, ASN1::decodeBER(hex2bin('1800'))['content']);
    }

    public function testValidTimes(): void
    {
        $t = ASN1::decodeBER("\x17\x0d991231235959Z")['content'];
        $this->assertInstanceOf(UTCTime::class, $t);
        $this->assertSame('1999-12-31 23:59:59', (string) $t);
        $t = ASN1::decodeBER("\x18\x1520240229120000.5+0530")['content'];
        $this->assertInstanceOf(GeneralizedTime::class, $t);
        $this->assertSame('2024-02-29T12:00:00.500000+05:30', $t->format('Y-m-d\\TH:i:s.uP'));
        $t = ASN1::decodeBER("\x17\x0b9912312359Z")['content'];
        $this->assertSame('1999-12-31 23:59:00', (string) $t);
    }

    public function testEmptyConstructedTimeIsRejected(): void
    {
        $this->expectException(UnexpectedValueException::class);
        self::decodeAsField(hex2bin('3700'), ASN1::TYPE_UTC_TIME);
    }

    public function testConstructedTimeWrappingATime(): void
    {
        $this->assertSame('1999-12-31 23:59:59', (string) self::decodeAsField("\x37\x0f\x17\x0d991231235959Z", ASN1::TYPE_UTC_TIME));
    }

    public function testManyIndefiniteLengthSiblings(): void
    {
        // SEQUENCE { SEQUENCE (indefinite) { 130 x SEQUENCE (indefinite) {} } }: wide, not deep
        $inner = "\x30\x80" . str_repeat("\x30\x80\x00\x00", 130) . "\x00\x00";
        $m = ASN1::map(ASN1::decodeBER("\x30" . ASN1::encodeLength(strlen($inner)) . $inner), self::SEQUENCE_OF_ANY);
        $this->assertInstanceOf(Constructed::class, $m);
        $this->assertCount(1, $m);
    }

    public function testGraphicStringTypeID(): void
    {
        $content = ASN1::decodeBER(hex2bin('190161'))['content'];
        $this->assertInstanceOf(GraphicString::class, $content);
        $this->assertSame(ASN1::TYPE_GRAPHIC_STRING, $content->getTypeID());
    }

    public function testTaggedCurrencyCodeIsNotTakenForAnInteger(): void
    {
        // MonetaryValue (QcEuLimitValue in qcStatements) with currency [2] 'aa'H: class 2 is
        // TYPE_INTEGER, so the CHOICE took it for the 'numeric' alternative and map() returned
        // the raw string, a TypeError
        $this->expectException(UnexpectedValueException::class);
        ASN1::map(ASN1::decodeBER(hex2bin('30098201aa020101020100')), Maps\MonetaryValue::MAP)['currency'];
    }

    public function testTaggedPrimitiveMappedAsBoolean(): void
    {
        $this->expectException(UnexpectedValueException::class);
        ASN1::map(ASN1::decodeBER(hex2bin('4101ff')), ['type' => ASN1::TYPE_BOOLEAN]);
    }

    public function testToArrayConvertsEveryKindOfChoiceValue(): void
    {
        // a CHOICE holds an array, a string or an Element in X.509 certificates and CRLs
        // (DN rules, ANY alternatives), which convertToPrimitive() did not accept
        $this->assertSame(['x' => ['a', 'b']], (new Choice('x', ['a', 'b']))->toArray(true));
        $this->assertSame(['x' => 'a'], (new Choice('x', 'a'))->toArray(true));
        $this->assertSame(['x' => "\x05\x00"], (new Choice('x', new Element("\x05\x00")))->toArray(true));
    }

    public function testNamedBitStringLongerThanItsNames(): void
    {
        // KeyUsage (9 named bits) encoded in 16 bits with digitalSignature and keyCertSign set:
        // array_fill() got a negative count, a ValueError
        // the same as the minimal encoding 03 02 02 84; bits past the names are ignored
        $minimal = $this->mapKeyUsage('03020284');
        $this->assertSame(['keyCertSign', 'digitalSignature'], $minimal);
        $this->assertSame($minimal, $this->mapKeyUsage('0303008400'));
        $this->assertSame($minimal, $this->mapKeyUsage('0304008400ff'));
    }

    /**
     * @return array<int, string>
     */
    private function mapKeyUsage(string $hex): array
    {
        $keyUsage = ASN1::map(ASN1::decodeBER(hex2bin($hex)), Maps\KeyUsage::MAP);
        $this->assertInstanceOf(BitString::class, $keyUsage);
        return $keyUsage->toArray();
    }

    public function testNamedBitStringWithoutUnusedBitsOctet(): void
    {
        $this->expectException(UnexpectedValueException::class);
        ASN1::map(ASN1::decodeBER(hex2bin('0300')), Maps\KeyUsage::MAP);
    }

    public function testExcessiveDepthInASequenceOfIsAnError(): void
    {
        // a rule for the elements of a SEQUENCE OF that fails with ExcessivelyDeepDataException,
        // as X509's extension rules do for a too deeply nested extension value, used to leave an
        // ExcessivelyDeepData element behind, which X509::listExtensions() then indexed
        $m = ASN1::map(
            ASN1::decodeBER(hex2bin('30023000')),
            ['type' => ASN1::TYPE_SEQUENCE, 'min' => 0, 'max' => -1, 'children' => ['type' => ASN1::TYPE_SEQUENCE, 'children' => []]],
            ['*' => static function (): never {
                throw new ExcessivelyDeepDataException('Depth exceeds safe limits');
            }]
        );
        $this->assertInstanceOf(Constructed::class, $m);
        $this->expectException(ExcessivelyDeepDataException::class);
        $this->assertCount(1, $m);
    }

    public function testTruncatedLongFormLength(): void
    {
        // 82 01: two length octets announced, one present; it was read as length 1
        $this->expectException(UnexpectedValueException::class);
        $pos = 0;
        ASN1::decodeLength(hex2bin('8201'), $pos);
    }

    public function testTruncatedLengthIsNotEndOfContents(): void
    {
        // SEQUENCE { UTCTime (constructed, indefinite) { [23] '740', 3 x UTCTime, 00 f4 } }:
        // 00 f4 announces 116 length octets and has none; read as a zero length, it passed for
        // end-of-contents when the indefinite length was measured, and the truncated element
        // was accepted
        $m = ASN1::map(
            ASN1::decodeBER(hex2bin('30183780970337343017033932351703303133170333323100f4')),
            self::SEQUENCE_OF_ANY
        );
        $this->assertInstanceOf(Constructed::class, $m);
        $this->expectException(UnexpectedValueException::class);
        $this->assertCount(1, $m);
    }

    public function testUnframeableElementBecomesBlobWhenBlobsAreEnabled(): void
    {
        // same data as testTruncatedLengthIsNotEndOfContents: the UTCTime's indefinite length
        // can't be measured, so it, and everything after it, is kept as MalformedData
        ASN1::enableBlobsOnBadDecodes();
        try {
            $m = ASN1::map(
                ASN1::decodeBER(hex2bin('30183780970337343017033932351703303133170333323100f4')),
                self::SEQUENCE_OF_ANY
            );
            $this->assertInstanceOf(Constructed::class, $m);
            $this->assertCount(1, $m);
            $this->assertInstanceOf(MalformedData::class, $m[0]);
            $this->assertSame('3780970337343017033932351703303133170333323100f4', bin2hex($m[0]->value));

            // the elements before the unframeable one are still decoded
            $m = ASN1::map(ASN1::decodeBER(hex2bin('30090201013780170100f4')), self::SEQUENCE_OF_ANY);
            $this->assertInstanceOf(Constructed::class, $m);
            $this->assertCount(2, $m);
            $this->assertInstanceOf(Integer::class, $m[0]);
            $this->assertInstanceOf(MalformedData::class, $m[1]);

            // with named children the blob lands under the key the element would have had
            $m = ASN1::map(ASN1::decodeBER(hex2bin('30090201013780170100f4')), [
                'type' => ASN1::TYPE_SEQUENCE,
                'children' => [
                    'a' => ['type' => ASN1::TYPE_INTEGER],
                    'b' => ['type' => ASN1::TYPE_UTC_TIME],
                ],
            ]);
            $this->assertInstanceOf(Constructed::class, $m);
            $this->assertInstanceOf(Integer::class, $m['a']);
            $this->assertInstanceOf(MalformedData::class, $m['b']);
        } finally {
            ASN1::disableBlobsOnBadDecodes();
        }
    }

    /**
     * A NUL byte in a UTCTime / GeneralizedTime must not make DateTime::createFromFormat() throw a ValueError
     */
    public function testTimeWithNulByte(): void
    {
        foreach ([[ASN1::TYPE_UTC_TIME, "2012010100\0000Z"], [ASN1::TYPE_GENERALIZED_TIME, "20120101000000\0Z"]] as [$tag, $content]) {
            $this->assertInstanceOf(Element::class, ASN1::decodeBER(chr($tag) . chr(strlen($content)) . $content)['content']);
        }
    }

    public function testNestedContentIsNotCopied(): void
    {
        // 100 nested SEQUENCEs around a 1MB OCTET STRING. each level used to keep its own copy of its content
        $encoded = "\x04\x83\x0f\x42\x40" . str_repeat('a', 1000000);
        $mapping = ['type' => ASN1::TYPE_OCTET_STRING];
        for ($i = 0; $i < 100; $i++) {
            $encoded = "\x30\x83" . substr(pack('N', strlen($encoded)), 1) . $encoded;
            $mapping = ['type' => ASN1::TYPE_SEQUENCE, 'children' => ['inner' => $mapping]];
        }

        $before = memory_get_usage();
        $decoded = ASN1::map(ASN1::decodeBER($encoded), $mapping);
        for ($i = 0; $i < 100; $i++) {
            $decoded = $decoded['inner'];
        }
        $this->assertInstanceOf(OctetString::class, $decoded);
        $this->assertSame(1000000, strlen($decoded->value));
        // every level is still referenced, via the parent of the level below it
        $this->assertLessThan(16 * 1024 * 1024, memory_get_usage() - $before);
    }

    public function testImplicitTagging(): void
    {
        $map = [
            'class' => ASN1::CLASS_CONTEXT_SPECIFIC,
            'cast' => 0,
        ];

        $this->assertSame('800105', bin2hex(ASN1::encodeDER(5, ['type' => ASN1::TYPE_INTEGER] + $map)));
        $this->assertSame('a000', bin2hex(ASN1::encodeDER([], ['type' => ASN1::TYPE_SEQUENCE, 'children' => []] + $map)));
        $this->assertSame('a003020105', bin2hex(ASN1::encodeDER(
            ['a' => 5],
            ['type' => ASN1::TYPE_SEQUENCE, 'children' => ['a' => ['type' => ASN1::TYPE_INTEGER]]] + $map
        )));
    }

    public function testGetEncodedOfAValueThatWasNotEncoded(): void
    {
        $value = new OctetString('hello');
        $this->assertSame('0405' . bin2hex('hello'), bin2hex($value->getEncoded()));
        $this->assertSame(7, $value->getEncodedLength());
        $this->assertFalse($value->hasEncoded());

        $this->assertSame('0101ff', bin2hex((new Boolean(true))->getEncoded()));

        // a decoded value keeps the encoding it was decoded from, even when that's not DER
        $value = ASN1::map(ASN1::decodeBER("\x04\x81\x05hello"), ['type' => ASN1::TYPE_OCTET_STRING]);
        $this->assertInstanceOf(OctetString::class, $value);
        $this->assertSame('048105' . bin2hex('hello'), bin2hex($value->getEncoded()));
    }

    public function testBooleanSetToItsDefaultIsOmitted(): void
    {
        // X.690 11.5: DER doesn't encode a value that's the same as the DEFAULT
        $this->assertSame('3000', bin2hex(ASN1::encodeDER(['cA' => new Boolean(false)], Maps\BasicConstraints::MAP)));
        $this->assertSame('3000', bin2hex(ASN1::encodeDER(['cA' => false], Maps\BasicConstraints::MAP)));
        $this->assertSame('30030101ff', bin2hex(ASN1::encodeDER(['cA' => new Boolean(true)], Maps\BasicConstraints::MAP)));
    }

    public function testAllOIDsCanBeLookedUp(): void
    {
        // ASN1 only loads the OID classes that it lists, so this makes sure that none in ASN1/OIDs were left out
        foreach (glob(__DIR__ . '/../../../phpseclib/File/ASN1/OIDs/*.php') as $file) {
            $class = 'phpseclib4\\File\\ASN1\\OIDs\\' . basename($file, '.php');
            foreach ($class::OIDs as $name => $oid) {
                $this->assertNotSame($name, ASN1::getOIDFromName($name), $class);
            }
        }
    }
}
