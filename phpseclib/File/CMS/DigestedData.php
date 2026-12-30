<?php

/**
 * Pure-PHP CMS / DigestedData Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode CMS / DigestedData files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\CMS;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Hash;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Types\OctetString;
use phpseclib4\File\{ASN1, CMS};
use phpseclib4\File\Common\Structure;

use function chunk_split;
use function hash_equals;
use function is_string;
use function str_replace;
use function str_starts_with;

/**
 * Pure-PHP CMS / DigestedData Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class DigestedData extends Structure
{
    public function __construct(string $data, string $hashAlgorithm = 'sha256')
    {
        ASN1::loadOIDs('Hashes');
        $hash = new Hash($hashAlgorithm);
        if (!str_starts_with($hashAlgorithm, 'md')) {
            $hashAlgorithm = "id-$hashAlgorithm";
        }
        $this->constructed = [
            'contentType' => 'id-digestedData',
            'content' => [
                // "If the encapsulated content type is id-data, then the value of version MUST be 0; however, if
                //  the encapsulated content type is other than id-data, then the value of version MUST be 2."
                'version' => 'v0',
                'digestAlgorithm' => ['algorithm' => $hashAlgorithm],
                'encapContentInfo' => [
                    'eContentType' => 'id-data',
                    'eContent' => new OctetString($data),
                ],
                'digest' => $hash->hash($data),
            ]
        ];
    }

    // CMS::load() takes care of the PEM / DER encoding toggling
    // if you want to load an array or Constructed as a SignedData instance you'll
    // need to call CMS\SignedData::load()
    /**
     * @param string|array<string, mixed>|Constructed $encoded
     */
    public static function load(string|array|Constructed $encoded): self
    {
        $r = new \ReflectionClass(self::class);
        $cms = $r->newInstanceWithoutConstructor();
        $cms->constructed = is_string($encoded) ? self::loadString($encoded) : $encoded;
        return $cms;
    }

    private static function loadString(string $encoded): Constructed
    {
        $decoded = ASN1::decodeBER($encoded);
        $cms = ASN1::mapConstructed($decoded, Maps\ContentInfo::MAP);
        // content is [0] EXPLICIT ANY: only a constructed type comes back as its raw encoding
        $content = $cms['content'];
        if (!$content instanceof Element) {
            throw new UnexpectedValueException('The ContentInfo content should be a constructed type');
        }
        $decoded = ASN1::decodeBER($content->value);
        // content is being replaced with a decoded version of itself so the original encoding is still good
        ASN1::disableCacheInvalidation();
        try {
            $content = ASN1::mapConstructed($decoded, Maps\DigestedData::MAP);
            // the depth is set before anything is decoded because the depths of the children are based on it
            $content->depth = $cms->depth + 1;
            $cms['content'] = $content;
        } finally {
            ASN1::enableCacheInvalidation();
        }
        $cms['content']->parent = $cms;
        $cms['content']->key = 'content';
        return $cms;
    }

    /**
     * @param array{binary?: bool, ...} $options
     */
    public function toString(array $options = []): string
    {
        if ($this->constructed instanceof Constructed) {
            ASN1::encodeDER($this->constructed['content'], Maps\DigestedData::MAP);
            $cms = ASN1::encodeDER($this->constructed, Maps\ContentInfo::MAP);
        } else {
            $temp = [
                'contentType' => $this->constructed['contentType'], // 99% of the time this'll be 'id-digestedData'
                'content' => new Element(ASN1::encodeDER($this->constructed['content'], Maps\DigestedData::MAP)),
            ];
            $cms = ASN1::encodeDER($temp, Maps\ContentInfo::MAP);
            $this->constructed = self::load($cms)->constructed;
        }

        if ($options['binary'] ?? CMS::$binary) {
            return $cms;
        }

        return "-----BEGIN CMS-----\r\n" . chunk_split(Strings::base64_encode($cms), 64) . '-----END CMS-----';
    }

    public function validate(): bool
    {
        $hash = new Hash(str_replace('id-', '', (string) $this->constructed['content']['digestAlgorithm']['algorithm']));
        $actual = $hash->hash((string) $this->constructed['content']['encapContentInfo']['eContent']);
        $expected = (string) $this->constructed['content']['digest'];
        return hash_equals($actual, $expected);
    }
}
