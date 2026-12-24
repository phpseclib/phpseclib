<?php

/**
 * ASN.1 Constructed Array Object
 *
 * Load the 'content' array key of constructed array objects on-demand.
 *
 * Does not implement ArrayObject. Altho this class implements all the same interfaces
 * that ArrayObject implements, ArrayObject adds additional functions that really
 * don't make a lot of sense in the context of phpseclib. eg. asort(), ksort(), etc.
 * offsetSet() kinda makes append() redundant as well.
 *
 * PHP version 8
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2025-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\ASN1;

use ArrayAccess;
use Countable;
use Exception;
use Iterator;
use Stringable;
use phpseclib4\Exception\{
    EOCException,
    EncodedDataUnavailableException,
    ExcessivelyDeepDataException,
    InvalidStateException,
    UnexpectedValueException
};
use phpseclib4\File\ASN1\Types\{BaseType, BitString, Boolean, Choice, Integer, OctetString};
use phpseclib4\File\{ASN1, CRL, X509};
use phpseclib4\File\CMS\EnvelopedData\KeyAgreeRecipient\EncryptedKey;
use phpseclib4\File\CMS\EnvelopedData\Recipient;
use phpseclib4\File\CMS\SignedData\Signer;

use function array_diff_key;
use function array_key_first;
use function array_key_last;
use function array_keys;
use function array_search;
use function array_values;
use function chr;
use function count;
use function current;
use function implode;
use function in_array;
use function is_array;
use function is_callable;
use function is_int;
use function key;
use function max;
use function next;
use function preg_quote;
use function preg_replace;
use function reset;
use function strlen;
use function substr;

/**
 * ASN.1 Constructed Array Object
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 * @implements ArrayAccess<int|string, mixed>
 * @implements Iterator<int|string, mixed>
 */
class Constructed implements ArrayAccess, Countable, Iterator, BaseType, Stringable
{
    /**
     * @var array{
     *     type: int,
     *     children?: array<string, mixed>,
     *     mapping?: array<int, string>,
     *     min?: int,
     *     max?: int,
     *     constant?: int,
     *     class?: int,
     *     cast?: int,
     *     optional?: true,
     *     explicit?: true,
     *     implicit?: true,
     *     default?: mixed,
     * }|null
     */
    private ?array $mapping = null;
    /**
     * @var array<int|string, mixed>|null
     */
    public ?array $decoded = null;
    public Choice|Constructed|null $parent = null;
    public int $depth = 0;
    public int|string $key;
    /**
     * @var array<string, callable|array<string, mixed>>
     */
    public array $rules = [];
    private string $wrapping = '';
    private bool $forcedCache = false;

    /**
     * The content is $buffer from $contentStart up to $contentEnd. $buffer is usually the whole of what was decoded,
     * shared with the parent and children, instead of a copy of just this element's content
     */
    private string $buffer;
    private int $contentStart;
    private int $contentEnd;

    /**
     * $encoded is the content unless $contentStart is set, in which case the content is $encoded from $contentStart
     * up to $contentEnd (or the end of $encoded)
     */
    public function __construct(
        string $encoded,
        private readonly int $class,
        private int $tag,
        private readonly int $start,
        private readonly int $encoded_pos,
        private readonly int $headerlength,
        private string $rawheader,
        private readonly bool $indefinite,
        ?int $contentStart = null,
        ?int $contentEnd = null
    ) {
        $this->buffer = $encoded;
        $this->contentStart = $contentStart ?? 0;
        $this->contentEnd = $contentEnd ?? strlen($encoded);
    }

    private function encoded(): string
    {
        return substr($this->buffer, $this->contentStart, $this->contentEnd - $this->contentStart);
    }

    // you'd want to do this if you have a non-universal tag.
    // like to identify if it's present in a SEQUENCE you need the original tag
    // but to decode it you need the tag in the mapping
    public function replaceTag(int $tag): void
    {
        $this->tag = $tag;
    }

    public function getTag(): int
    {
        return $this->tag;
    }

    /**
     * @param array{
     *     type: int,
     *     children?: array<string, mixed>,
     *     mapping?: array<int, string>,
     *     min?: int,
     *     max?: int,
     *     constant?: int,
     *     class?: int,
     *     cast?: int,
     *     optional?: true,
     *     explicit?: true,
     *     implicit?: true,
     *     default?: mixed,
     * } $mapping
     * @param array<string, callable|array<string, mixed>> $rules
     */
    public function linkMapping(array $mapping, array $rules = []): void
    {
        $this->mapping = $mapping;
        $this->rules = $rules;
    }

    public function offsetExists(mixed $offset): bool
    {
        // `__isset()` is for stuff like $r->offset whereas `offsetExists()` is for stuff like $r['offset']
        self::decodeCurrent();

        return isset($this->decoded[$offset]);
    }

    public function enableForcedCache(): void
    {
        $this->forcedCache = true;
    }

    public function disableForcedCache(): void
    {
        $this->forcedCache = false;
    }

    public function isCacheForced(): bool
    {
        return $this->forcedCache;
    }

    private function calculateIndefiniteLength(int &$offset, int $depth = 1): int
    {
        $origOffset = $offset;
        while (true) {
            $pos = $this->contentStart + $offset;
            if ($this->contentEnd - $pos >= 2 && substr($this->buffer, $pos, 2) === "\0\0") {
                $offset += 2;
                break;
            }
            ASN1::decodeTag($this->buffer, $pos, $this->contentEnd);
            $length = ASN1::decodeLength($this->buffer, $pos, $this->contentEnd);
            $offset = $pos - $this->contentStart;
            if (!isset($length)) {
                // the nested element is one level deeper than this one; its siblings are not
                $nested = $depth;
                self::incrementDepth($nested);
                $this->calculateIndefiniteLength($offset, $nested);
            } else {
                $offset += $length;
            }
        }

        return $offset - $origOffset;
    }

    public function &offsetGet(mixed $offset): mixed
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran; if you want to get the array keys do ->toArray()');
        }

        self::decodeCurrent();

        if (!isset($this->decoded[$offset])) {
            //throw new UnexpectedValueException("The requested offset '$offset' was not found");
            //this is https://en.wikipedia.org/wiki/Autovivification
            $this->decoded[$offset] = [];
            if (ASN1::invalidateCache()) {
                $this->invalidateCache();
            }
        }

        if ($this->decoded[$offset] instanceof Constructed) {
            try {
                $this->decoded[$offset]->decodeCurrent();
            } catch (Exception $e) {
                if (ASN1::isBlobsOnBadDecodesEnabled()) {
                    $temp = new MalformedData($this->decoded[$offset]->encoded());
                    return $temp;
                }
                throw $e;
            }
        }

        return $this->decoded[$offset];
    }

    public function count(): int
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran; if you want to get the array keys do ->toArray()');
        }

        self::decodeCurrent();

        return count($this->decoded);
    }

    public function reconstituteKeyHelper(): ?string
    {
        if (!isset($this->key)) {
            return null;
        }
        return $this->parent === null || !isset($this->parent->key) ? (string) $this->key : $this->parent->reconstituteKeyHelper() . '/' . $this->key;
    }

    private function reconstituteKey(): string
    {
        $key = $this->reconstituteKeyHelper();
        return isset($key) ? " ($key)" : '';
    }

    // $this->depth is normally set in either setSeqOuterLoop() or setSeqInnerLoop(), however,
    // constructed OCTET_STRINGs and BIT_STRINGs keep track of the depth via the $depth parameter
    // to decodeCurrent()
    private function decodeCurrent(?int $depth = null): void
    {
        if (isset($this->decoded)) {
            return;
        }

        $mapping = $this->mapping;
        $rules = $this->rules;

        $offset = 0;
        $decoded = [];

        if ($this->tag != $mapping['type']) {
            $key = $this->reconstituteKey();
            throw new UnexpectedValueException('Found ' . ASN1::convertTypeConstantToString($this->tag) . ' - expecting ' . ASN1::convertTypeConstantToString($mapping['type']) . $key);
        }

        /*
         * let's say you have a CMS with a 5,202,560 byte PDF embedded within it as a indefinite length OCTET STRING
         * that's in 5202x 1,000 byte chunks and 1x 560 byte chunk. without this code it takes 0.21s to load it.
         * with this chunk of code it takes 0.11s. at least on PHP 8.3
         *
         * the basic idea is that if you have something like this:
         *
         * OCTET STRING
         *   OCTET STRING
         *   OCTET STRING
         *   OCTET STRING
         *   ...
         *
         * that all the nested OCTET STRINGS save for the last one will match.
         *
         * if you have something like this otoh:
         *
         * OCTET STRING
         *   OCTET STRING
         *     OCTET STRING
         *       OCTET STRING
         *         ...
         *
         * then it should parse that using the existing logic
         */
        if ($this->tag === ASN1::TYPE_OCTET_STRING && $this->contentEnd > $this->contentStart && $this->buffer[$this->contentStart] === chr(ASN1::TYPE_OCTET_STRING)) {
            $sample = ASN1::decodeBER($this->buffer, $this->start + $offset, $this->contentStart + $offset, $this->contentEnd);
            $len = $sample['length'];
            // the header bytes go into the pattern, so they have to be quoted, and PCRE caps {n} at 65535
            if ($len <= 65535) {
                $taglength = preg_quote(chr(ASN1::TYPE_OCTET_STRING) . ASN1::encodeLength($len), '#');
                $prefix = preg_replace('#((?:' . $taglength . '.{' . $len . '})*).*#s', '$1', $this->encoded());
                $chunks = $prefix === null ? null : preg_replace('#' . $taglength . '(.{' . $len . '})#s', '$1', $prefix);
                // on a PCRE error (eg. backtrack limit) fall back to the loop below
                if ($chunks !== null) {
                    $this->contentStart += strlen($prefix);
                    $result = $chunks;
                }
            }
        }

        $malformed = null;

        $content_len = $this->contentEnd - $this->contentStart;
        while ($offset < $content_len) {
            $elementOffset = $offset;
            try {
                $temp = ASN1::decodeBER($this->buffer, $this->start + $offset, $this->contentStart + $offset, $this->contentEnd);
                $offset += $temp['headerlength'];

                $length = $temp['length'] ?? $this->calculateIndefiniteLength($offset);
                if (isset($temp['length'])) {
                    $offset += $length;
                } else {
                    $temp['actuallength'] = $length;
                    if ($temp['content'] instanceof Constructed) {
                        $temp['content']->contentEnd = $temp['content']->contentStart + $length;
                    }
                }
                $decoded[] = $temp;
            } catch (EOCException $e) {
                if (!$this->indefinite) {
                    throw new UnexpectedValueException('End-of-contents in definite-length content', previous: $e);
                }
                break;
            } catch (Exception $e) {
                $canHoldBlob = $this->tag === ASN1::TYPE_SEQUENCE || $this->tag === ASN1::TYPE_SET;
                if (!$canHoldBlob || !ASN1::isBlobsOnBadDecodesEnabled() || $e instanceof ExcessivelyDeepDataException) {
                    throw $e;
                }
                $malformed = new MalformedData(substr($this->buffer, $this->contentStart + $elementOffset, $content_len - $elementOffset));
                break;
            }
        }

        switch ($this->tag) {
            // implicit time tags should never be explicit but sometimes they none-the-less are.
            // the following URLs elaborate
            // https://github.com/phpseclib/phpseclib/commit/511f55de3d1d504e4686f9d558a3c10709b413f8
            // https://github.com/phpseclib/phpseclib/issues/1388
            case ASN1::TYPE_GENERALIZED_TIME:
            case ASN1::TYPE_UTC_TIME:
                if (!$this->parent instanceof Constructed) {
                    throw new InvalidStateException('The only parent to a constructed time tag should be Constructed');
                }
                if (!count($decoded)) {
                    throw new UnexpectedValueException('Constructed time without content');
                }
                $this->parent->decoded[$this->key] = ASN1::map($decoded[0], $mapping);
                $this->decoded = [];
                break;
            case ASN1::TYPE_BIT_STRING:
            case ASN1::TYPE_OCTET_STRING:
                $result ??= '';
                $excessivelyDeepData = false;
                $segments = [];
                foreach ($decoded as $content) {
                    // the 'type' of a tagged element is its class, which can equal BIT STRING (3)
                    if (isset($content['constant'])) {
                        throw new UnexpectedValueException('All subtags of a constructed string should be the same type as the constructed string itself (found a tagged element)');
                    }
                    if ($content['content'] instanceof Constructed) {
                        /** @var Choice */
                        $temp = ASN1::map($content, [
                            'type' => ASN1::TYPE_CHOICE,
                            'children' => [
                                'data' => ['type' => $this->tag]
                            ]
                        ]);
                        $temp->key = 0;
                        $temp['data']->depth = $depth ?? $this->depth;
                        try {
                            self::incrementDepth($temp['data']->depth);
                            $temp['data']->decodeCurrent($temp['data']->depth);
                        } catch (ExcessivelyDeepDataException $e) {
                            if (!ASN1::isBlobsOnBadDecodesEnabled() || isset($depth)) {
                                throw $e;
                            }
                            $excessivelyDeepData = true;
                        }
                        $segments[] = (string) $temp['data'];
                        continue;
                    }
                    if ($content['type'] != $this->tag) {
                        $error = 'All subtags of a constructed string should be the same type as the constructed string itself';
                        $error = "$error (found " . ASN1::convertTypeConstantToString($content['type']) . '; expected ' . ASN1::convertTypeConstantToString($this->tag) . ')';
                        throw new UnexpectedValueException($error);
                    }
                    $segments[] = (string) $content['content'];
                }
                if ($this->tag === ASN1::TYPE_BIT_STRING) {
                    // X.690 8.6.4: every segment starts with its own unused-bits octet,
                    // and only the last segment may have unused bits
                    $unused = "\0";
                    $last = count($segments) - 1;
                    foreach ($segments as $i => $segment) {
                        if ($segment === '') {
                            throw new UnexpectedValueException('A BIT STRING segment is missing its unused-bits octet');
                        }
                        if ($i < $last && $segment[0] !== "\0") {
                            throw new UnexpectedValueException('Only the last BIT STRING segment may have unused bits');
                        }
                        $unused = $segment[0];
                        $result .= substr($segment, 1);
                    }
                    $result = $unused . $result;
                } else {
                    $result .= implode('', $segments);
                }
                if ($excessivelyDeepData) {
                    $value = new ExcessivelyDeepData($this->rawheader . $result);
                } elseif ($this->tag === ASN1::TYPE_BIT_STRING) {
                    $value = new BitString($result);
                } else {
                    $value = new OctetString($result);
                }
                if ($this->parent instanceof Constructed) {
                    $this->parent->decoded[$this->key] = $value;
                } else {
                    $this->parent['data'] = $value;
                }
                $this->decoded = [];
                break;
            case ASN1::TYPE_SEQUENCE:
                /** @var array<string, mixed> $children */
                $children = $mapping['children'];

                if (isset($mapping['min']) && isset($mapping['max'])) {
                    $this->decoded = $this->setSeqOuterLoop($decoded, $children);
                    break;
                }

                $map = [];
                $keys = array_keys($children);
                $j = 0;

                for ($i = 0; $i < count($decoded); $i++) {
                    $temp = $decoded[$i];
                    $tempClass = ASN1::CLASS_UNIVERSAL;
                    if (isset($temp['constant'])) {
                        $tempClass = $temp['type'];
                    }

                    while ($j < count($keys)) {
                        $key = $keys[$j++];
                        $child = $children[$key];
                        $candidate = $this->setSeqInnerLoop($child, $temp, $tempClass, $key);
                        if ($candidate) {
                            // Got the match: use it.
                            $map[$key] = $candidate;
                            if (isset($rules[$key]) && !$map[$key] instanceof Element) {
                                if (!is_callable($rules[$key])) {
                                    if (!$map[$key] instanceof Constructed && !$map[$key] instanceof Choice) {
                                        $message = "Unable to propagate rule to '$key'";
                                        $current = self::reconstituteKey();
                                        if (strlen($current)) {
                                            $message .= " from $current";
                                        }
                                        throw new UnexpectedValueException($message);
                                    }
                                    $map[$key]->rules = $rules[$key];
                                } else {
                                    self::applyRule($rules[$key], $map[$key]);
                                    $this->rules = [];
                                }
                            }
                            break;
                        // if there are more elements than we're expecting
                        } elseif ($j === count($keys)) {
                            if (ASN1::isBlobsOnBadDecodesEnabled()) {
                                break 2;
                            }
                            throw new UnexpectedValueException("Found data that doesn't map to any key (" . implode(', ', array_keys($map)) . ')');
                        } elseif (isset($child['default'])) {
                            $map[$key] = self::fillInDefault($child);
                        } elseif (!isset($child['optional'])) {
                            if (ASN1::isBlobsOnBadDecodesEnabled()) {
                                $map[$key] = new MalformedData((string) $temp['content']);
                                break;
                            }
                            throw new UnexpectedValueException("Unable to find a matching element for $key in the SEQUENCE");
                        }
                    }
                }

                // after we've found all the $decoded elements that match we need to look to see if any that should have been
                // included are missing and if so then if those missing ones are optional
                while ($j < count($keys)) {
                    $key = $keys[$j++];
                    $child = $children[$key];
                    if (isset($child['default'])) {
                        $map[$key] = self::fillInDefault($child);
                    } elseif (!isset($child['optional'])) {
                        if (ASN1::isBlobsOnBadDecodesEnabled()) {
                            break;
                        }
                        throw new UnexpectedValueException("Unable to find a matching element for $key in the SEQUENCE");
                    }
                }

                // if there were less elements than we were expecting
                if (!ASN1::isBlobsOnBadDecodesEnabled() && $j < count($decoded)) {
                    throw new UnexpectedValueException('There were ' . count($decoded) . " elements found in the decoded data but we're only expecting " . count($keys) . ' (' . implode(', ', array_keys($map)) . ')');
                }

                $this->decoded = $map;
                break;
            // the main diff between sets and sequences is that in a sequence the elements must appear in a specific order whereas
            // in a set they can appear in any order
            case ASN1::TYPE_SET:
                $children = $mapping['children'];

                if (isset($mapping['min']) && isset($mapping['max'])) {
                    $this->decoded = $this->setSeqOuterLoop($decoded, $children);
                    break;
                }

                $map = [];

                for ($i = 0; $i < count($decoded); $i++) {
                    $temp = $decoded[$i];
                    $tempClass = ASN1::CLASS_UNIVERSAL;
                    if (isset($temp['constant'])) {
                        $tempClass = $temp['type'];
                    }

                    foreach ($mapping['children'] as $key => $child) {
                        if (isset($map[$key])) {
                            continue;
                        }

                        $candidate = $this->setSeqInnerLoop($child, $temp, $tempClass, $key);
                        if (!$candidate) {
                            continue;
                        }

                        // Got the match: use it.
                        $map[$key] = $candidate;
                        if ($map[$key] instanceof Constructed && isset($rules[$key])) {
                            $map[$key]->rules = $rules[$key];
                        }
                        break;
                    }
                }

                foreach ($mapping['children'] as $key => $child) {
                    if (!isset($map[$key])) {
                        if (isset($child['default'])) {
                            $map[$key] = self::fillInDefault($child);
                        } elseif (!isset($child['optional'])) {
                            if (ASN1::isBlobsOnBadDecodesEnabled()) {
                                if (!count($decoded)) {
                                    throw new UnexpectedValueException("Unable to find a matching element for $key in the SET");
                                }
                                $map[$key] = new MalformedData($decoded[count($decoded) - 1]['content']);
                                break;
                            }
                            throw new UnexpectedValueException("Unable to find a matching element for $key in the SET");
                        }
                    }
                }

                $this->decoded = $map;
                $this->rules = $rules;
                break;
            default:
                throw new UnexpectedValueException('Unable to decode element (' . $this->tag . ') @ ' . $this->start);
        }

        if (isset($malformed)) {
            $key = null;
            // could also do !isset($mapping['max]). every map that has $mapping['min'] set also has $mapping['max'] set
            if (!isset($mapping['min'])) {
                foreach (array_keys($mapping['children']) as $candidate) {
                    if (!isset($this->decoded[$candidate])) {
                        $key = $candidate;
                        break;
                    }
                }
            }
            if (isset($key)) {
                $this->decoded[$key] = $malformed;
            } else {
                $this->decoded[] = $malformed;
            }
        }
    }

    /**
     * @param array{
     *     type: int,
     *     children?: array<string, mixed>,
     *     mapping?: array<int, string>,
     *     min?: int,
     *     max?: int,
     *     constant?: int,
     *     class?: int,
     *     cast?: int,
     *     optional?: true,
     *     explicit?: true,
     *     implicit?: true,
     *     default?: mixed,
     * } $child
     */
    private static function fillInDefault(array $child): BaseType
    {
        if ($child['type'] == ASN1::TYPE_INTEGER && isset($child['mapping'])) {
            $temp = new Integer(array_search($child['default'], $child['mapping']));
            $temp->mappedValue = $child['default'];
            return $temp;
        }
        switch ($child['type']) {
            case ASN1::TYPE_BOOLEAN:
                return new Boolean($child['default']);
            case ASN1::TYPE_INTEGER:
                return new Integer($child['default']);
            case ASN1::TYPE_SEQUENCE:
                $encoded = ASN1::encodeDER($child['default'], array_diff_key($child, ['default' => 1]));
                $decoded = ASN1::decodeBER($encoded);
                $result = ASN1::map($decoded, $child);
                if ($result instanceof Element) {
                    throw new InvalidStateException("Maps shouldn't have default values that decode to an Element");
                }
                return $result;
        }
        throw new UnexpectedValueException('An unsupported default type was encountered');
    }

    /**
     * The raw encoding of a child that is mapped to ANY: the whole element, or for an
     * EXPLICIT tag the element inside it. For tagged elements decodeBER's 'start' is the
     * position after the header.
     *
     * @param array{
     *     start: int,
     *     headerlength: int,
     *     length?: ?int,
     *     type: int,
     *     constant?: int,
     *     content: Element|BaseType|string,
     *     actuallength?: int,
     * } $temp
     * @param array{
     *     type: int,
     *     children?: array<string, mixed>,
     *     mapping?: array<int, string>,
     *     min?: int,
     *     max?: int,
     *     constant?: int,
     *     class?: int,
     *     cast?: int,
     *     optional?: true,
     *     explicit?: true,
     *     implicit?: true,
     *     default?: mixed,
     * } $mapping
     */
    private function rawChild(array $temp, array $mapping): string
    {
        $start = $temp['start'] - $this->start - (isset($temp['constant']) ? $temp['headerlength'] : 0);
        $length = $temp['length'] ?? $temp['actuallength'];
        if (isset($mapping['explicit'])) {
            return substr($this->buffer, $this->contentStart + $start + $temp['headerlength'], $length);
        }
        return substr($this->buffer, $this->contentStart + $start, $length + $temp['headerlength']);
    }

    /**
     * @param list<array{
     *     start: int,
     *     headerlength: int,
     *     length?: ?int,
     *     type: int,
     *     constant?: int,
     *     content: Element|BaseType|string,
     *     actuallength?: int,
     * }> $decoded
     * @param array{
     *     type: int,
     *     children?: array<string, mixed>,
     *     mapping?: array<int, string>,
     *     min?: int,
     *     max?: int,
     *     constant?: int,
     *     class?: int,
     *     cast?: int,
     *     optional?: true,
     *     explicit?: true,
     *     implicit?: true,
     *     default?: mixed,
     * } $children
     * @return list<BaseType|Element>
     */
    private function setSeqOuterLoop(array $decoded, array $children): array
    {
        $rules = $this->rules;
        $map = [];

        foreach ($decoded as $key => $content) {
            try {
                $temp = ASN1::map($content, $children, $rules);
                if ($temp instanceof Constructed || $temp instanceof Choice) {
                    $temp->depth = $this->depth;
                    self::incrementDepth($temp->depth);
                    $temp->parent = $this;
                    $temp->key = $key;
                    if (isset($rules['*'])) {
                        if (!is_callable($rules['*'])) {
                            $temp->rules = $rules['*'];
                        } else {
                            self::applyRule($rules['*'], $temp);
                            $this->rules = [];
                        }
                    }
                }
                $map[] = $temp;
            } catch (EncodedDataUnavailableException | ExcessivelyDeepDataException $e) {
                // as in setSeqInnerLoop: a blob only when blobs on bad decodes are enabled
                if (!ASN1::isBlobsOnBadDecodesEnabled() && $e instanceof ExcessivelyDeepDataException) {
                    throw $e;
                }
                $data = $this->rawChild($content, $children);
                $map[] = $e instanceof EncodedDataUnavailableException ? new Element($data) : new ExcessivelyDeepData($data);
            }
        }

        return $map;
    }

    /**
     * Applies a decoding rule
     *
     * Rules run when an element is first decoded, which, for elements nested a few levels down, can
     * be well after mapInExtensions() and the like have turned cache invalidation back on. Whatever
     * a rule changes is part of decoding, not a change to the structure, so it shouldn't invalidate
     * the cached encoding, otherwise the whole structure gets re-encoded the next time it's needed.
     */
    private static function applyRule(callable $rule, mixed &$value): void
    {
        $invalidateCache = ASN1::invalidateCache();
        ASN1::disableCacheInvalidation();
        try {
            $rule($value);
        } finally {
            if ($invalidateCache) {
                ASN1::enableCacheInvalidation();
            }
        }
    }

    /**
     * @param array{
     *     type: int,
     *     children?: array<string, mixed>,
     *     mapping?: array<int, string>,
     *     min?: int,
     *     max?: int,
     *     constant?: int,
     *     class?: int,
     *     cast?: int,
     *     optional?: true,
     *     explicit?: true,
     *     implicit?: true,
     *     default?: mixed,
     * } $child
     * @param array{
     *     start: int,
     *     headerlength: int,
     *     length?: ?int,
     *     type: int,
     *     constant?: int,
     *     content: Element|BaseType|string,
     *     actuallength?: int,
     * } $temp
     */
    private function setSeqInnerLoop(array $child, array $temp, int $tempClass, string $key): BaseType|Element|null
    {
        $rules = isset($this->rules[$key]) && is_array($this->rules[$key]) ? $this->rules[$key] : [];

        $maymatch = true;
        if ($child['type'] != ASN1::TYPE_CHOICE) {
            $childClass = ASN1::CLASS_UNIVERSAL;
            $constant = null;
            if (isset($child['class'])) {
                $childClass = $child['class'];
                $constant = $child['cast'];
            } elseif (isset($child['constant'])) {
                $childClass = ASN1::CLASS_CONTEXT_SPECIFIC;
                $constant = $child['constant'];
            }
            if (isset($constant) && isset($temp['constant'])) {
                // Can only match if constants and class match.
                $maymatch = $constant == $temp['constant'] && $childClass == $tempClass;
            } elseif (!isset($constant) && !isset($temp['constant'])) {
                // Can only match if no constant expected and type matches or is generic.
                $maymatch = in_array($child['type'], [$temp['type'], ASN1::TYPE_ANY, ASN1::TYPE_CHOICE]);
            } else {
                $maymatch = false;
            }
        } elseif (isset($child['constant'])) {
            // a CHOICE that is itself tagged is identified by that tag. its alternatives
            // can't be used to tell it apart from a sibling with the same CHOICE definition
            // (eg. issuerLogo [1] / subjectLogo [2] in RFC 9399's LogotypeExtn).
            $maymatch = isset($temp['constant']) &&
                $child['constant'] == $temp['constant'] &&
                $tempClass === ASN1::CLASS_CONTEXT_SPECIFIC;
        }

        if ($maymatch) {
            // Attempt submapping.
            try {
                $candidate = ASN1::map($temp, $child, $rules);
                if ($candidate instanceof Constructed || $candidate instanceof Choice) {
                    $candidate->depth = $this->depth;
                    self::incrementDepth($candidate->depth);
                    $candidate->parent = $this;
                    $candidate->key = $key;
                }
            // altho the data is unavailable to ASN1 it _is_ available to Constructed
            } catch (EncodedDataUnavailableException | ExcessivelyDeepDataException $e) {
                if (!ASN1::isBlobsOnBadDecodesEnabled() && $e instanceof ExcessivelyDeepDataException) {
                    throw $e;
                }
                $data = $this->rawChild($temp, $child);
                return $e instanceof EncodedDataUnavailableException ? new Element($data) : new ExcessivelyDeepData($data);
            } catch (UnexpectedValueException) {
                $maymatch = false;
            }
        }

        return $maymatch ? $candidate : null;
    }

    public function invalidateCache(): void
    {
        $this->rawheader = '';
        $this->buffer = '';
        $this->contentStart = $this->contentEnd = 0;
        $this->wrapping = '';

        if ($this->parent) {
            $this->parent->invalidateCache();
        }
    }

    public function offsetSet(mixed $offset, mixed $value): void
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran');
        }

        self::decodeCurrent();

        if (!isset($offset)) {
            // from <https://www.php.net/manual/en/language.types.array.php>:
            // "if no key is specified, the maximum of the existing int indices is taken,
            //  and the new key will be that maximum value plus 1 (but at least 0)"
            $keys = $this->keys();
            $max = count($keys) ? max($keys) : false;
            $offset = is_int($max) ? $max + 1 : 0;
            // also from the above URL:
            // "Note that the maximum integer key used for this need not currently exist in the array.
            //  It need only have existed in the array at some time since the last time the array was re-indexed."
            // (this functionality is not emulated and i've no intention to do so)
        }

        $this->decoded[$offset] = $value;

        if (ASN1::invalidateCache()) {
            $this->invalidateCache();
        }
    }

    public function offsetUnset(mixed $offset): void
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran');
        }

        self::decodeCurrent();

        unset($this->decoded[$offset]);

        $this->invalidateCache();
    }

    public function firstKey(): mixed
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran');
        }

        self::decodeCurrent();

        return array_key_first($this->decoded);
    }

    public function lastKey(): mixed
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran');
        }

        self::decodeCurrent();

        return array_key_last($this->decoded);
    }

    public function rekey(): void
    {
        // this is mainly intended to turn a sparse numerically indexed array into a dense array

        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran');
        }

        // no point in messing with $this->decoded if it hasn't been messed with
        if (!$this->decoded) {
            return;
        }

        $this->decoded = array_values($this->decoded);
    }

    public function __debugInfo(): array
    {
        if ($this->mapping === null) {
            // by default __debugInfo is recursive so if we want this to show the full
            // array all we gotta do is do "return $this->decoded;"
            $temp = [
                'encoded' => '...',
                'class' => $this->class,
                'tag' => $this->tag,
                'start' => $this->start,
                'encoded_pos' => $this->encoded_pos,
                'headerlength' => $this->headerlength
            ];
            return $temp;
        }

        self::decodeCurrent();

        foreach ($this->decoded as $key => $value) {
            if ($value instanceof Constructed && !isset($value->decoded)) {
                // if we rely on __debugInfo's built-in recursiveness then we wouldn't be able to
                // replace Constructed objects with OctetString or BitString objects
                try {
                    $value->__debugInfo();
                } catch (Exception $e) {
                    if (ASN1::isBlobsOnBadDecodesEnabled()) {
                        $this->decoded[$key] = new MalformedData($value->encoded());
                    } else {
                        throw $e;
                    }
                }
            }
            // ideally for an X509 cert, unless __debugInfo were called _directly_ on it, we'd
            // render the X509 cert differently. eg. as the PEM vs the broken down PEM
            if ($value instanceof X509 || $value instanceof CRL) {
                $value->enableHideFullDecode();
            }
        }

        return $this->decoded;
    }

    public function hasTypeID(): bool
    {
        return false;
    }

    public function setWrapping(string $wrapping): void
    {
        $this->wrapping = $wrapping;
    }

    public function hasWrapping(): bool
    {
        return strlen($this->wrapping) !== 0;
    }

    public function getEncodedWithWrapping(): string
    {
        return $this->wrapping . $this->rawheader . $this->encoded();
    }

    public function hasEncoded(): bool
    {
        return strlen($this->rawheader) !== 0;
    }

    public function getEncoded(): string
    {
        return $this->rawheader . $this->encoded();
    }

    public function getEncodedLength(): int
    {
        return strlen($this->rawheader) + $this->contentEnd - $this->contentStart;
    }

    public function setEncoded(string $header, string $encoded): void
    {
        $this->rawheader = $header;
        $this->buffer = $encoded;
        $this->contentStart = 0;
        $this->contentEnd = strlen($encoded);
    }

    public function getEncodedWithoutHeader(): string
    {
        return $this->encoded();
    }

    /**
     * @return list<int|string>
     */
    public function keys(): array
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran; if you want to get the array keys do ->toArray()');
        }

        self::decodeCurrent();

        return array_keys($this->decoded);
    }

    public function rewind(): void
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran; if you want to get the array keys do ->toArray()');
        }

        self::decodeCurrent();

        reset($this->decoded);
    }

    public function current(): mixed
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran; if you want to get the array keys do ->toArray()');
        }

        self::decodeCurrent();

        return current($this->decoded);
    }

    public function key(): mixed
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran; if you want to get the array keys do ->toArray()');
        }

        self::decodeCurrent();

        return key($this->decoded);
    }

    public function next(): void
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran; if you want to get the array keys do ->toArray()');
        }

        self::decodeCurrent();

        next($this->decoded);
    }

    public function valid(): bool
    {
        if (!$this->mapping) {
            throw new InvalidStateException('map() has not been ran; if you want to get the array keys do ->toArray()');
        }

        self::decodeCurrent();

        $key = key($this->decoded);
        if (!isset($key)) {
            return false;
        }

        return isset($this->decoded[key($this->decoded)]);
    }

    public function hasMapping(): bool
    {
        return $this->mapping !== null;
    }

    /**
     * @return array<int|string, mixed>|'...'
     */
    public function currentlyDecoded(): array|string
    {
        if (!$this->decoded) {
            return '...';
        }

        $output = [];
        foreach ($this->decoded as $key => $value) {
            if ($value instanceof Constructed) {
                $output[$key] = $value->decoded ? $value->currentlyDecoded() : '...';
            } else {
                $output[$key] = $value;
            }
        }
        return $output;
    }

    /**
     * @return array<int|string, mixed>
     */
    public function toArray(bool $convertPrimitives = false): array
    {
        if ($this->mapping === null) {
            throw new InvalidStateException('Cannot convert Constructed object to an array when no mapping has been provided');
        }

        self::decodeCurrent();
        $result = [];
        foreach ($this->decoded as $key => $value) {
            try {
                if ($value instanceof Constructed || $value instanceof Choice || $value instanceof Signer || $value instanceof Recipient || $value instanceof EncryptedKey) {
                    $value = $value->toArray($convertPrimitives);
                } elseif ($convertPrimitives) {
                    $value = ASN1::convertToPrimitive($value);
                }
                $result[$key] = $value;
            } catch (Exception $e) {
                if (ASN1::isBlobsOnBadDecodesEnabled()) {
                    $value = match ($value::class) {
                        Choice::class => $value->value->encoded(),
                        Constructed::class => $value->encoded(),
                        default => throw new UnexpectedValueException($value::class . ' found - expecting Choice or Constructed', previous: $e)
                    };
                    $result[$key] = new MalformedData($value);
                    continue;
                }
                throw $e;
            }
        }

        return $result;
    }

    public function __toString(): string
    {
        if (!$this->hasEncoded()) {
            throw new UnexpectedValueException('Unable to convert constructed to string');
        }
        return $this->getEncoded();
    }

    private static function incrementDepth(int &$depth): void
    {
        $depth++;
        if ($depth === ASN1::getRecursionDepth()) {
            throw new ExcessivelyDeepDataException("Depth exceeds safe limits ($depth)");
        }
    }
}
