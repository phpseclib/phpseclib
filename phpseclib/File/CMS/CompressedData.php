<?php

/**
 * Pure-PHP CMS / CompressedData Parser
 *
 * PHP version 8.1+
 *
 * Encode and decode CMS / CompressedData files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\CMS;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Exception\{BadConfigurationException, UnsupportedValueException, UnexpectedValueException};
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\{ASN1, CMS};
use phpseclib4\File\Common\Structure;

use function chunk_split;
use function function_exists;
use function is_string;
use function zlib_encode;

/**
 * Pure-PHP CMS / CompressedData Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class CompressedData extends Structure
{
    private ?string $decompressed = null;
    private ?string $compressed = null;
    private static int $maxContentSize = 16 * 1024 * 1024;

    public function __construct(string $data)
    {
        if (!function_exists('zlib_encode')) {
            throw new BadConfigurationException('zlib_encode() is not available');
        }
        $this->decompressed = $data;
        $compressed = zlib_encode($data, ZLIB_ENCODING_DEFLATE);
        $this->compressed = (string) $compressed;
        $this->constructed = [
            'contentType' => 'id-ct-compressedData',
            'content' => [
                'version' => 'v0',
                'compressionAlgorithm' => ['algorithm' => 'id-alg-zlibCompress'],
                'encapContentInfo' => [
                    'eContentType' => 'id-data',
                    'eContent' => $compressed,
                ],
            ]
        ];
    }

    /**
     * Sets the largest content getContent() will decompress, in bytes
     *
     * Defaults to 16 MB.
     */
    public static function setMaxContentSize(int $size): void
    {
        self::$maxContentSize = $size;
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
            $content = ASN1::mapConstructed($decoded, Maps\CompressedData::MAP);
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
            ASN1::encodeDER($this->constructed['content'], Maps\CompressedData::MAP);
            $cms = ASN1::encodeDER($this->constructed, Maps\ContentInfo::MAP);
        } else {
            $temp = [
                'contentType' => $this->constructed['contentType'], // 99% of the time this'll be 'id-compressedData'
                'content' => new Element(ASN1::encodeDER($this->constructed['content'], Maps\CompressedData::MAP)),
            ];
            $cms = ASN1::encodeDER($temp, Maps\ContentInfo::MAP);
            $this->constructed = self::load($cms)->constructed;
        }

        if ($options['binary'] ?? CMS::$binary) {
            return $cms;
        }

        return "-----BEGIN CMS-----\r\n" . chunk_split(Strings::base64_encode($cms), 64) . '-----END CMS-----';
    }

    public function getContent(): string
    {
        $compressed = (string) $this->constructed['content']['encapContentInfo']['eContent'];
        if ($this->decompressed === null || $this->compressed !== $compressed) {
            $result = Strings::decompress($compressed, self::$maxContentSize);
            if ($result === null) {
                throw new UnsupportedValueException('Unable to decompress the content');
            }
            $this->decompressed = $result;
            $this->compressed = $compressed;
        }
        return $this->decompressed;
    }
}
