<?php

/**
 * Pure-PHP PFX (PKCS#12) Parser
 *
 * The PFX RFC is quite terrible, as discussed in https://www.cs.auckland.ac.nz/~pgut001/pubs/pfx.html
 *
 * PHP version 8.1+
 *
 * Encode and decode PFX files.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2025-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File;

use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\{Hash, PublicKeyLoader};
use phpseclib4\Crypt\Common\Traits\ASN1AlgorithmIdentifier;
use phpseclib4\Exception\{
    BadDecryptionException,
    InvalidArgumentException,
    PasswordNeededException,
    UnexpectedValueException,
    UnsupportedAlgorithmException
};
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Types\{BaseString, BaseType, OctetString};
use phpseclib4\File\Common\Signable;

use function array_keys;
use function array_unique;
use function array_values;
use function count;
use function hash_equals;
use function is_array;
use function is_string;
use function preg_replace;
use function random_bytes;
use function strtolower;

/**
 * Pure-PHP PFX (PKCS#12) Parser
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 * @implements \ArrayAccess<string, mixed>
 * @implements \Iterator<string, mixed>
 */
class PFX implements \ArrayAccess, \Countable, \Iterator, \Stringable
{
    use ASN1AlgorithmIdentifier;

    /**
     * @var Constructed|array<string, mixed>
     */
    public Constructed|array $pfx = [
        'version' => 'v3',
        'authSafe' => [
            'contentType' => 'id-data',
            'content' => []
        ]
    ];
    private ?string $password = '';
    /** @var list<array{type: string, reason: string}> */
    private array $skipped = [];

    // same as OpenSSL
    // setting this to null will mean that a MAC isn't included
    private static ?string $defaultHashAlgorithm = 'sha256';
    // differs from OpenSSL, which defaults to 8, regardless of the hash
    // https://www.rfc-editor.org/rfc/rfc7292#page-23, however, states this:
    // "Ideally, the salt is as long as the output of the hash function being
    //  used and consists of completely random bits."
    private static int $defaultSaltLength = 32;

    public function __construct()
    {
        ASN1::loadOIDs('CMS');
        ASN1::loadOIDs('PFX');
    }

    /**
     * @param string|array<string, mixed>|Constructed $pfx
     */
    public static function load(
        #[\SensitiveParameter] string|array|Constructed $pfx,
        #[\SensitiveParameter] ?string $password = null
    ): self {
        $temp = new self();
        try {
            $temp->pfx = is_string($pfx) ? self::loadString($pfx, $password, $temp->skipped) : $pfx;
        } catch (PasswordNeededException $e) {
            if (isset($password)) {
                throw $e;
            }
            $temp->skipped = [];
            $temp->pfx = self::loadString($pfx, $password = '', $temp->skipped);
        }
        $temp->password = $password;
        return $temp;
    }

    /**
     * @param list<array{type: string, reason: string}> $skipped
     */
    private static function loadString(
        #[\SensitiveParameter] string $pfx,
        #[\SensitiveParameter] ?string $password,
        array &$skipped
    ): Constructed {
        ASN1::disableCacheInvalidation();
        try {
            $decoded = ASN1::decodeBER($pfx);
            $pfx = ASN1::mapConstructed($decoded, Maps\PFX::MAP);

            $hasMAC = isset($pfx['macData']);
            if ($hasMAC) {
                if (!isset($password)) {
                    throw new PasswordNeededException('A MAC was found, however, no password has been provided');
                }
                self::verifyMAC($pfx['macData'], $pfx['authSafe']['content']->value, $password);
            }

            $decoded = ASN1::decodeBER($pfx['authSafe']['content']->value);
            $cms = ASN1::mapConstructed($decoded, Maps\AuthenticatedSafe::MAP);

            // RFC 7292 lets each SafeContents be encrypted separately and each PKCS8ShroudedKeyBag have its own
            // password. phpseclib only supports one password so, rather than failing outright, whatever can't be
            // decrypted (or decoded) is skipped. getSkippedBags() can be used to see what was skipped.
            //
            // if a password was used, nothing could be decrypted with it and there's no MAC to say the password
            // is correct then the password is almost certainly incorrect and an exception is thrown instead.
            $passwordWorked = $passwordFailed = false;
            $firstError = null;
            $skip = function (string $type, \Throwable $e) use (&$skipped, &$firstError): void {
                $skipped[] = ['type' => $type, 'reason' => $e->getMessage()];
                $firstError ??= $e;
            };

            // entries are removed after the loops are done since removing them during iteration skips entries
            $removeContentInfos = [];
            foreach ($cms as $key => $content) {
                switch ((string) $content['contentType']) {
                    case 'id-data': // id-data from CMS specs
                        $decoded = ASN1::decodeBER((string) $content['content']);
                        $contents = ASN1::mapConstructed($decoded, Maps\SafeContents::MAP);
                        break;
                    case 'id-encryptedData':
                        if (!isset($password)) {
                            throw new PasswordNeededException('Encrypted data was found, however, no password has been provided');
                        }
                        try {
                            $decoded = ASN1::decodeBER((string) $content['content']);
                            $encrypted = ASN1::mapConstructed($decoded, Maps\CMSEncryptedData::MAP);
                            $cipher = self::getCryptoObjectFromAlgorithmIdentifier($encrypted['encryptedContentInfo']['contentEncryptionAlgorithm'], $password);
                            $decrypted = $cipher->decrypt((string) $encrypted['encryptedContentInfo']['encryptedContent']);
                            $decoded = ASN1::decodeBER($decrypted);
                            $contents = ASN1::mapConstructed($decoded, Maps\SafeContents::MAP);
                            // decoding is done lazily. decrypting with the wrong password produces random data that
                            // can make it past the padding check and the outer decoding. iterating over the bags
                            // decodes each one's outer SEQUENCE (but not the certificates or keys in them) so that
                            // errors are caught here
                            foreach ($contents as $value) {
                                if (!isset($value['bagId'])) {
                                    throw new UnexpectedValueException('SafeBag does not have a bagId');
                                }
                            }
                        } catch (\Exception $e) {
                            $passwordFailed = true;
                            $skip('id-encryptedData', $e);
                            $removeContentInfos[] = $key;
                            continue 2;
                        }
                        break;
                    default:
                        // eg. id-envelopedData (public-key privacy mode), which phpseclib doesn't support
                        $skip((string) $content['contentType'], new UnsupportedAlgorithmException("$content[contentType] is not supported"));
                        $removeContentInfos[] = $key;
                        continue 2;
                }

                $isEncrypted = (string) $content['contentType'] === 'id-encryptedData';
                $loadedBags = 0;
                $removeBags = [];
                foreach ($contents as $subkey => $value) {
                    try {
                        $bagId = (string) $value['bagId'];
                    } catch (\Exception $e) {
                        $skip('SafeBag', $e);
                        $removeBags[] = $subkey;
                        continue;
                    }
                    if ($bagId === 'PKCS8ShroudedKeyBag' && !isset($password)) {
                        $skip($bagId, new PasswordNeededException('A PKCS8ShroudedKeyBag was found, however, no password has been provided'));
                        $removeBags[] = $subkey;
                        continue;
                    }
                    try {
                        $contents[$subkey]['bagValue'] = match ($bagId) {
                            'PKCS8ShroudedKeyBag' => PublicKeyLoader::load((string) $value['bagValue'], $password),
                            'KeyBag' => PublicKeyLoader::load((string) $value['bagValue']),
                            'CertBag' => self::handleCertBag((string) $value['bagValue']),
                            // other bag types (CRLBag, SecretBag, SafeContentsBag, etc) are left as is
                            default => $value['bagValue']
                        };
                        if ($bagId === 'PKCS8ShroudedKeyBag') {
                            $passwordWorked = true;
                        }
                        $loadedBags++;
                    } catch (\Exception $e) {
                        if ($bagId === 'PKCS8ShroudedKeyBag') {
                            $passwordFailed = true;
                        }
                        $skip($bagId, $e);
                        $removeBags[] = $subkey;
                    }
                }
                // the password is only known to have worked for encrypted SafeContents if something in it loaded
                if ($isEncrypted && count($contents)) {
                    if ($loadedBags) {
                        $passwordWorked = true;
                    } else {
                        $passwordFailed = true;
                    }
                }
                if (count($removeBags)) {
                    foreach ($removeBags as $subkey) {
                        unset($contents[$subkey]);
                    }
                    $contents->rekey();
                }
                $cms[$key]['content'] = $contents;
                $cms[$key]['content']->parent = $cms[$key];
            }

            if ($passwordFailed && !$passwordWorked && !$hasMAC) {
                throw new BadDecryptionException('Unable to decrypt anything with the provided password', previous: $firstError);
            }

            if (count($removeContentInfos)) {
                foreach ($removeContentInfos as $key) {
                    unset($cms[$key]);
                }
                $cms->rekey();
            }
            $pfx['authSafe']['content'] = $cms;
            $pfx['authSafe']['content']->parent = $pfx['authSafe'];
        } finally {
            ASN1::enableCacheInvalidation();
        }

        return $pfx;
    }

    /**
     * Verifies the MAC
     *
     * The MAC is the only thing that protects the integrity of unencrypted bags and it's also the only way to tell if
     * the password is correct when the bags aren't encrypted
     *
     * @see https://www.rfc-editor.org/rfc/rfc7292#section-4
     */
    private static function verifyMAC(
        Constructed $macData,
        #[\SensitiveParameter] string $authSafe,
        #[\SensitiveParameter] string $password
    ): void {
        $algorithm = (string) $macData['mac']['digestAlgorithm']['algorithm'];
        // the OIDs are named id-sha256, id-sha3/256, etc, save for md2 and md5
        $hashAlgorithm = preg_replace('#^id-#', '', $algorithm);
        try {
            $hash = new Hash($hashAlgorithm);
        } catch (\Exception $e) {
            throw new UnsupportedAlgorithmException("$algorithm is not a supported MAC algorithm", previous: $e);
        }
        $iterations = isset($macData['iterations']) ? (int) (string) $macData['iterations'] : 1;
        $hash->setPassword($password, (string) $macData['macSalt'], $iterations);
        $mac = $hash->hash($authSafe);
        if (!hash_equals((string) $macData['mac']['digest'], $mac)) {
            throw new BadDecryptionException('MAC verification failed: either the password is incorrect or the PFX has been modified');
        }
    }

    /**
     * Sets the default hash algorithm
     *
     * Setting this to null will mean that a MAC isn't included
     */
    public static function setHashAlgorithm(?string $algo): void
    {
        if ($algo === null) {
            self::$defaultHashAlgorithm = null;
            return;
        }
        switch (strtolower($algo)) {
            case 'md2':
            case 'md5':
            case 'sha1':
            case 'sha224':
            case 'sha256':
            case 'sha384':
            case 'sha512':
            case 'sha512/224':
            case 'sha512/256':
            case 'sha3/224':
            case 'sha3/256':
            case 'sha3/384':
            case 'sha3/512':
                break;
            default:
                throw new UnsupportedAlgorithmException("$algo is an unsupported hash algorithm");
        }
        self::$defaultHashAlgorithm = $algo;
    }

    /**
     * Sets the iteration count
     */
    public static function setIterationCount(int $count): void
    {
        self::$defaultIterationCount = $count;
    }

    /**
     * Sets the salt length
     */
    public static function setSaltLength(int $length): void
    {
        self::$defaultSaltLength = $length;
    }

    // PrivateKey objects are designed to be immutable hence their use of withPassword()
    // PFX is *not* designed to be immutable
    public function setPassword(#[\SensitiveParameter] ?string $password = null): void
    {
        if (!isset($password)) {
            $this->removePassword();
            return;
        }
        if (isset($this->password)) { // there already is a password; simply changing the password is sufficient
            foreach ($this->pfx['authSafe']['content'] as $key => $value) {
                $value = &$this->pfx['authSafe']['content'][$key];
                foreach ($value['content'] as $subkey => $subvalue) {
                    $subvalue = &$value['content'][$subkey];
                    if ($subvalue['bagId'] == 'PKCS8ShroudedKeyBag') {
                        $subvalue['bagValue'] = $subvalue['bagValue']->withPassword($password);
                    }
                    unset($subvalue);
                }
                unset($value);
            }
        } else { // there is no password but there will be; CertBag's need to be moved around
            $certs = [];
            $attributes = ['friendlyNames' => [], 'localKeyIDs' => []];
            foreach ($this->pfx['authSafe']['content'] as $key => $value) {
                $value = &$this->pfx['authSafe']['content'][$key];
                if ($value['contentType'] == 'id-encryptedData') {
                    throw new UnexpectedValueException('Found id-encryptedData in an unencrypted PFX file');
                }
                if ($value['contentType'] != 'id-data') {
                    throw new UnexpectedValueException("Found $value[contentType], expected id-data");
                }
                $numCertBags = 0;
                foreach ($value['content'] as $subkey => $subvalue) {
                    $subvalue = &$value['content'][$subkey];
                    switch ($subvalue['bagId']) {
                        case 'PKCS8ShroudedKeyBag':
                            throw new UnexpectedValueException('Found PKCS8ShroudedKeyBag in an unencrypted PFX file');
                        case 'KeyBag':
                            $subvalue['bagId'] = 'PKCS8ShroudedKeyBag';
                            $subvalue['bagValue'] = $subvalue['bagValue']->withPassword($password);
                            break;
                        case 'CertBag':
                            $numCertBags++;
                    }
                    unset($subvalue);
                }
                if ($numCertBags === count($value['content'])) {
                    $value['contentType'] = 'id-encryptedData';
                    continue;
                }
                foreach ($value['content'] as $subkey => $subvalue) {
                    $subvalue = $value['content'][$subkey];
                    if ($subvalue['bagId'] == 'CertBag') {
                        if (isset($subvalue['bagAttributes'])) {
                            foreach ($subvalue['bagAttributes'] as $attr) {
                                switch ($attr['type']) {
                                    case 'pkcs-9-at-localKeyId':
                                        $var = 'localKeyIDs';
                                        break;
                                    case 'pkcs-9-at-friendlyName':
                                        $var = 'friendlyNames';
                                        break;
                                    default:
                                        continue 2;
                                }
                                foreach ($attr['value'] as $attrValue) {
                                    $attributes[$var][count($certs)][] = $attrValue;
                                }
                            }
                        }
                        $certs[] = $subvalue['bagValue']['certValue'];
                        unset($value['content'][$subkey]);
                    }
                }
                if ($numCertBags) {
                    if ($value['content'] instanceof Constructed) {
                        $value['content']->rekey();
                    } else {
                        $value['content'] = array_values($value['content']);
                    }
                }
                unset($value);
            }
            foreach ($certs as $i => $cert) {
                $this->add($cert, friendlyName: $attributes['friendlyNames'][$i] ?? null, localKeyID: $attributes['localKeyIDs'][$i] ?? null);
            }
        }
        $this->password = $password;
    }

    public function removePassword(): void
    {
        if (!isset($this->password)) {
            return;
        }

        $this->password = null;

        foreach ($this->pfx['authSafe']['content'] as $key => $value) {
            $value = &$this->pfx['authSafe']['content'][$key];
            foreach ($value['content'] as $subkey => $subvalue) {
                $subvalue = &$value['content'][$subkey];
                if ($subvalue['bagId'] == 'PKCS8ShroudedKeyBag') {
                    $subvalue['bagId'] = 'KeyBag';
                    $subvalue['bagValue'] = $subvalue['bagValue']->withoutPassword();
                }
                unset($subvalue);
            }
            if ($value['contentType'] == 'id-encryptedData') {
                $value['contentType'] = 'id-data';
            }
            unset($value);
        }
        unset($this->pfx['macData']);
    }

    /**
     * @param string|BaseString|list<string|BaseString>|null $friendlyName
     * @param string|BaseString|list<string|BaseString>|null $localKeyID
     */
    public function add(
        #[\SensitiveParameter] X509|PrivateKey $obj,
        string|BaseString|array|null $friendlyName = null,
        string|BaseString|array|null $localKeyID = null
    ): void {
        $extra = [];
        if (isset($friendlyName) || isset($localKeyID)) {
            if (isset($friendlyName)) {
                if (!is_array($friendlyName)) {
                    $value = [$friendlyName];
                } else {
                    foreach ($friendlyName as $temp) {
                        // @phpstan-ignore instanceof.alwaysTrue, booleanAnd.alwaysFalse (Native array elements are not type-enforced; this guard validates the documented string|BaseString element contract.)
                        if (!is_string($temp) && !$temp instanceof BaseString) {
                            throw new UnexpectedValueException('Arrays must contain either strings or instances of BaseString');
                        }
                    }
                    $value = $friendlyName;
                }
                if (count($value)) {
                    $extra['bagAttributes'][] = [
                        'type' => 'pkcs-9-at-friendlyName',
                        'value' => $value,
                    ];
                }
            }
            if (isset($localKeyID)) {
                if (!is_array($localKeyID)) {
                    $value = [$localKeyID];
                } else {
                    foreach ($localKeyID as $temp) {
                        // @phpstan-ignore instanceof.alwaysTrue, booleanAnd.alwaysFalse (Native array elements are not type-enforced; this guard validates the documented string|BaseString element contract.)
                        if (!is_string($temp) && !$temp instanceof BaseString) {
                            throw new UnexpectedValueException('Arrays must contain either strings or instances of BaseString');
                        }
                    }
                    $value = $localKeyID;
                }
                if (count($value)) {
                    $extra['bagAttributes'][] = [
                        'type' => 'pkcs-9-at-localKeyId',
                        'value' => $value,
                    ];
                }
            }
        }
        if ($obj instanceof PrivateKey) {
            if (isset($this->password)) {
                $obj = [
                    'bagId' => 'PKCS8ShroudedKeyBag',
                    'bagValue' => $obj->withPassword($this->password),
                ] + $extra;
            } else {
                $obj = [
                    'bagId' => 'KeyBag',
                    'bagValue' => $obj->withoutPassword(),
                ] + $extra;
            }
            $this->pfx['authSafe']['content'][] = [
                'contentType' => 'id-data',
                'content' => [$obj]
            ];
        } else {
            $obj = [
                'bagId' => 'CertBag',
                'bagValue' => [
                    'certId' => 'x509Certificate',
                    'certValue' => $obj,
                ]
            ] + $extra;
            $this->pfx['authSafe']['content'][] = [
                'contentType' => isset($this->password) ? 'id-encryptedData' : 'id-data',
                'content' => [$obj]
            ];
        }
    }

    /**
     * @param array{
     *     encryptionAlgorithm?: string,
     *     encryptionScheme?: string,
     *     PRF?: string,
     *     iterationCount?: int,
     *     hashAlgorithm?: string,
     *     saltLength?: int,
     *     ...
     * } $options
     */
    public function toString(array $options = []): string
    {
        foreach ($this->pfx['authSafe']['content'] as $key => $value) {
            $value = &$this->pfx['authSafe']['content'][$key];
            switch ($value['contentType']) {
                case 'id-data':
                    foreach ($value['content'] as $subkey => $subvalue) {
                        $subvalue = &$value['content'][$subkey];
                        self::encodeBag($subvalue);
                        unset($subvalue);
                    }
                    $value['content'] = new OctetString(ASN1::encodeDER($value['content'], Maps\AuthenticatedSafe::MAP));
                    break;
                case 'id-encryptedData':
                    $crypt = self::getCryptoObjectFromParams($this->password, $options);
                    foreach ($value['content'] as $subkey => $subvalue) {
                        $subvalue = &$value['content'][$subkey];
                        self::encodeBag($subvalue);
                        unset($subvalue);
                    }
                    $value['content'] = ASN1::encodeDER($value['content'], Maps\SafeContents::MAP);
                    $value['content'] = new OctetString($crypt->encrypt($value['content']));
                    $value['content'] = [
                        'version' => 'v0',
                        'encryptedContentInfo' => [
                            'contentType' => 'id-data',
                            'contentEncryptionAlgorithm' => $crypt->getMetaData('algorithmIdentifier'),
                            'encryptedContent' => $value['content'],
                        ],
                    ];
                    $value['content'] = new Element(ASN1::encodeDER($value['content'], Maps\CMSEncryptedData::MAP));
            }
            unset($value);
        }

        $this->pfx['authSafe']['content'] = new OctetString(ASN1::encodeDER($this->pfx['authSafe']['content'], Maps\AuthenticatedSafe::MAP));

        $hashAlgorithm = $options['hashAlgorithm'] ?? self::$defaultHashAlgorithm;
        $saltLength = $options['saltLength'] ?? self::$defaultSaltLength;
        $iterationCount = $options['iterationCount'] ?? self::$defaultIterationCount;
        if ($hashAlgorithm && isset($this->password)) {
            $salt = random_bytes($saltLength);
            $hash = new Hash($hashAlgorithm);
            $hash->setPassword($this->password, $salt, $iterationCount);
            $mac = $hash->hash($this->pfx['authSafe']['content']->value);
            $this->pfx['macData'] = [
                'mac' => [
                    'digestAlgorithm' => [
                        'algorithm' => 'id-' . $hashAlgorithm,
                        'parameters' => null,
                    ],
                    'digest' => $mac,
                ],
                'macSalt' => $salt,
                'iterations' => $iterationCount,
            ];
        }

        $output = ASN1::encodeDER($this->pfx, Maps\PFX::MAP);

        $temp = self::load($output, $this->password);
        $this->pfx = $temp->pfx;

        return $output;
    }

    private static function encodeBag(mixed &$bag): void
    {
        switch ($bag['bagId']) {
            case 'CertBag':
                $bag['bagValue']['certValue'] = new OctetString($bag['bagValue']['certValue']->getEncoded());
                $bag['bagValue'] = new Element(ASN1::encodeDER($bag['bagValue'], Maps\CertBag::MAP));
                break;
            case 'KeyBag':
            case 'PKCS8ShroudedKeyBag':
                $bag['bagValue'] = new Element($bag['bagValue']->toString('PKCS8', ['binary' => true]));
        }
        $bag = new Element(ASN1::encodeDER($bag, Maps\SafeBag::MAP));
    }

    /**
     * Returns true if the PFX has a MAC
     *
     * The MAC is the only thing that protects the integrity of the bags that aren't encrypted (and the certificates
     * are often not encrypted). When there's a MAC it's always verified but a PFX without one loads all the same.
     * Best practices would dictate rejecting PFX files without one unless there's some other way to know that they
     * haven't been tampered with.
     */
    public function hasMAC(): bool
    {
        return isset($this->pfx['macData']);
    }

    /**
     * Returns the bags (or encrypted SafeContents) that couldn't be loaded
     *
     * eg. a PKCS8ShroudedKeyBag with a different password or a bag that's malformed. Skipped bags aren't returned
     * by getAll(), etc, and aren't included when the PFX is saved.
     *
     * @return list<array{type: string, reason: string}>
     */
    public function getSkippedBags(): array
    {
        return $this->skipped;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $this->compile();
        return $this->pfx instanceof Constructed ? $this->pfx->toArray() : $this->pfx;
    }

    private static function handleCertBag(string $value): Constructed
    {
        $decoded = ASN1::decodeBER($value);
        $result = ASN1::mapConstructed($decoded, Maps\CertBag::MAP);
        if ($result['certId'] == 'x509Certificate') {
            $result['certValue'] = X509::load((string) $result['certValue'], ASN1::FORMAT_DER);
        }
        return $result;
    }

    public function __toString(): string
    {
        return $this->toString();
    }

    public function &offsetGet(mixed $offset): mixed
    {
        $this->compile();
        return $this->pfx[$offset];
    }

    public function offsetExists(mixed $offset): bool
    {
        return isset($this->pfx[$offset]);
    }

    public function offsetSet(mixed $offset, mixed $value): void
    {
        $this->pfx[$offset] = $value;
    }

    public function offsetUnset(mixed $offset): void
    {
        unset($this->pfx[$offset]);
    }

    public function count(): int
    {
        return is_array($this->pfx) ? count($this->pfx) : $this->pfx->count();
    }

    public function rewind(): void
    {
        $this->compile();
        $this->pfx->rewind();
    }

    public function current(): mixed
    {
        $this->compile();
        return $this->pfx->current();
    }

    public function key(): mixed
    {
        $this->compile();
        return $this->pfx->key();
    }

    public function next(): void
    {
        $this->compile();
        $this->pfx->next();
    }

    public function valid(): bool
    {
        $this->compile();
        return $this->pfx->valid();
    }

    /**
     * @return list<string>
     */
    public function keys(): array
    {
        return $this->pfx instanceof Constructed ? $this->pfx->keys() : array_keys($this->pfx);
    }

    public function __debugInfo(): array
    {
        $this->compile();
        return $this->pfx->__debugInfo();
    }

    public function getEncoded(): string
    {
        $this->compile();
        return $this->toString();
    }

    private function compile(): void
    {
        if (!$this->pfx instanceof Constructed) {
            $temp = self::load("$this", $this->password);
            $this->pfx = $temp->pfx;
        }
        if ($this->pfx->hasEncoded()) {
            return;
        }
        "$this";
    }

    /**
     * @return list<string|BaseType|Element>
     */
    private function getNames(string $type): array
    {
        $names = [];

        foreach ($this->pfx['authSafe']['content'] as $key => $value) {
            $value = $this->pfx['authSafe']['content'][$key];
            foreach ($value['content'] as $subkey => $subvalue) {
                $subvalue = $value['content'][$subkey];
                if (isset($subvalue['bagAttributes'])) {
                    foreach ($subvalue['bagAttributes'] as $attr) {
                        if ($attr['type'] == $type) {
                            foreach ($attr['value'] as $subattr) {
                                $names[] = $subattr;
                            }
                        }
                    }
                }
            }
        }

        return array_values(array_unique($names));
    }

    /**
     * @return list<string|BaseType|Element>
     */
    public function getFriendlyNames(): array
    {
        return $this->getNames('pkcs-9-at-friendlyName');
    }

    /**
     * @return list<string|BaseType|Element>
     */
    public function getLocalKeyIDs(): array
    {
        return $this->getNames('pkcs-9-at-localKeyId');
    }

    /**
     * @return list<PrivateKey|X509|BaseType|Element>
     */
    private function pluck(?string $type = null, string|BaseString|null $search = null): array
    {
        $objects = [];

        foreach ($this->pfx['authSafe']['content'] as $key => $value) {
            $value = $this->pfx['authSafe']['content'][$key];
            foreach ($value['content'] as $subkey => $subvalue) {
                if (isset($type)) {
                    if (!isset($subvalue['bagAttributes'])) {
                        continue;
                    }
                    $matchFound = false;
                    foreach ($subvalue['bagAttributes'] as $attr) {
                        if ($attr['type'] == $type) {
                            foreach ($attr['value'] as $subattr) {
                                if (is_string($search) || $search::class === $subattr::class) {
                                    if ($subattr instanceof BaseString) {
                                        if ($subattr->isConvertable()) {
                                            $subattr = $subattr->toUTF8String();
                                        }
                                    }
                                    if ("$subattr" == "$search") {
                                        $matchFound = true;
                                    }
                                }
                            }
                        }
                    }
                    if (!$matchFound) {
                        continue;
                    }
                }
                $subvalue = $value['content'][$subkey];
                switch ($subvalue['bagId']) {
                    case 'KeyBag':
                    case 'PKCS8ShroudedKeyBag':
                        $objects[] = $subvalue['bagValue'];
                        break;
                    case 'CertBag':
                        $objects[] = $subvalue['bagValue']['certValue'];
                }
            }
        }

        return $objects;
    }

    /**
     * @return list<PrivateKey|X509|BaseType|Element>
     */
    public function getAll(): array
    {
        return $this->pluck();
    }

    /**
     * @return list<X509>
     */
    public function getCertificates(): array
    {
        $arr = $this->getAll();
        $x509 = [];
        foreach ($arr as $el) {
            if ($el instanceof X509) {
                $x509[] = $el;
            }
        }
        return $x509;
    }

    /**
     * @return list<PrivateKey>
     */
    public function getPrivateKeys(): array
    {
        $arr = $this->getAll();
        $keys = [];
        foreach ($arr as $el) {
            if ($el instanceof PrivateKey) {
                $keys[] = $el;
            }
        }
        return $keys;
    }

    /**
     * @return list<PrivateKey|X509|BaseType|Element>
     */
    public function pluckByFriendlyName(string|BaseString $value): array
    {
        return $this->pluck('pkcs-9-at-friendlyName', $value);
    }

    /**
     * @return list<PrivateKey|X509|BaseType|Element>
     */
    public function pluckByLocalKeyID(string|BaseString $value): array
    {
        return $this->pluck('pkcs-9-at-localKeyId', $value);
    }

    public function pfxFromFriendlyName(string|BaseString $value): self
    {
        $temp = new self();
        $temp->password = $this->password;
        foreach ($this->pluckByFriendlyName($value) as $object) {
            $temp->add($object);
        }
        return $temp;
    }

    public function pfxFromLocalKeyID(string|BaseString $value): self
    {
        $temp = new self();
        $temp->password = $this->password;
        foreach ($this->pluckByLocalKeyID($value) as $object) {
            $temp->add($object);
        }
        return $temp;
    }

    public function sign(string|Signable $source): string
    {
        $objects = $this->getAll();
        $message = 'Signatures can only be performed if there are *exactly* one private key and one matching X509 cert OR if there is just one private key, no more no less';
        if (count($objects) > 2 || !count($objects)) {
            throw new InvalidArgumentException("$message - x1");
        }
        if (count($objects) === 1) {
            $private = $objects[0];
            if (!$private instanceof PrivateKey) {
                throw new InvalidArgumentException("$message - x2");
            }
        } else {
            switch (true) {
                case $objects[0] instanceof PrivateKey && $objects[1] instanceof X509:
                    $private = $objects[0];
                    $public = $objects[1];
                    break;
                case $objects[0] instanceof X509 && $objects[1] instanceof PrivateKey:
                    $public = $objects[0];
                    $private = $objects[1];
                    break;
                default:
                    throw new InvalidArgumentException("$message - x3");
            }
            $publicKey = (string) $public->getPublicKey();
            $privateKey = $private->getPublicKey()->toString('PKCS8');
            if ($publicKey != $privateKey) {
                throw new InvalidArgumentException("$message - x4");
            }
        }

        if (isset($public)) {
            $source->copySigningX509Attributes($public);
        }
        /** @var string $signature */
        $signature = $private->sign($source);

        return $signature;
    }
}
