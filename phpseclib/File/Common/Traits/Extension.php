<?php

/**
 * Extension Helper for misc ASN1 classes
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2025-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\Common\Traits;

use phpseclib4\Common\Functions\Arrays;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\{Constructed, Element, Maps};
use phpseclib4\File\ASN1\Types\{BaseType, Boolean, Choice, OID, OctetString};

use function array_key_last;
use function array_keys;
use function array_values;
use function chr;
use function count;
use function in_array;
use function inet_ntop;
use function inet_pton;
use function is_array;
use function is_string;
use function strlen;
use function substr;

/**
 * Extension Helper for misc ASN1 classes
 *
 * Used by X509, CSR and CRL
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
trait Extension
{
    /**
     * @return array{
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
     * }|true|null
     */
    private static function getMapping(string $extnId): array|bool|null
    {
        if (isset(self::$extensions[$extnId])) { // @phpstan-ignore staticProperty.notFound (The extension registry is optional on trait consumers; isset treats an absent registry as unregistered.)
            return self::$extensions[$extnId];
        }

        return match ($extnId) {
            'id-ce-keyUsage' => Maps\KeyUsage::MAP,
            'id-ce-basicConstraints' => Maps\BasicConstraints::MAP,
            'id-ce-subjectKeyIdentifier' => Maps\KeyIdentifier::MAP,
            'id-ce-cRLDistributionPoints' => Maps\CRLDistributionPoints::MAP,
            'id-ce-authorityKeyIdentifier' => Maps\AuthorityKeyIdentifier::MAP,
            'id-ce-certificatePolicies' => Maps\CertificatePolicies::MAP,
            'id-ce-extKeyUsage' => Maps\ExtKeyUsageSyntax::MAP,
            // id-ce = certificate extension
            // id-pe = private extension
            'id-pe-authorityInfoAccess' => Maps\AuthorityInfoAccessSyntax::MAP,
            'id-pe-subjectInfoAccess' => Maps\SubjectInfoAccessSyntax::MAP,
            'id-ce-subjectAltName' => Maps\SubjectAltName::MAP,
            'id-ce-privateKeyUsagePeriod' => Maps\PrivateKeyUsagePeriod::MAP,
            'id-ce-issuerAltName' => Maps\IssuerAltName::MAP,
            'id-ce-policyMappings' => Maps\PolicyMappings::MAP,
            'id-ce-nameConstraints' => Maps\NameConstraints::MAP,

            // from https://datatracker.ietf.org/doc/html/rfc3739
            'id-ce-subjectDirectoryAttributes' => Maps\SubjectDirectoryAttributes::MAP,
            'id-pe-qcStatements' => Maps\QCStatements::MAP,

            // from https://datatracker.ietf.org/doc/html/rfc9399
            'id-pe-logotype' => Maps\LogotypeExtn::MAP,

            'netscape-cert-type' => Maps\netscape_cert_type::MAP,
            'netscape-comment' => Maps\netscape_comment::MAP,
            'netscape-ca-policy-url' => Maps\netscape_ca_policy_url::MAP,

            // the following OIDs are unsupported but we don't want them to be removed when saving.

            'entrustVersInfo' => true,
            // http://support.microsoft.com/kb/287547
            '1.3.6.1.4.1.311.20.2' => true, // szOID_ENROLL_CERTTYPE_EXTENSION
            '1.3.6.1.4.1.311.21.1' => true, // szOID_CERTSRV_CA_VERSION
            // "SET Secure Electronic Transaction Specification"
            // http://www.maithean.com/docs/set_bk3.pdf
            '2.23.42.7.0' => true, // id-set-hashedRootKey
            // "Certificate Transparency"
            // https://tools.ietf.org/html/rfc6962
            '1.3.6.1.4.1.11129.2.4.2' => true,
            // "Qualified Certificate statements"
            // https://tools.ietf.org/html/rfc3739#section-3.2.6
            '1.3.6.1.5.5.7.1.3' => true,

            // CRL extensions
            // OpenSSL seems to allow these in X509 certs so i guess we will as well
            'id-ce-cRLNumber' => Maps\CRLNumber::MAP,
            'id-ce-deltaCRLIndicator' => Maps\CRLNumber::MAP,
            'id-ce-issuingDistributionPoint' => Maps\IssuingDistributionPoint::MAP,
            'id-ce-freshestCRL' => Maps\CRLDistributionPoints::MAP,
            'id-ce-cRLReasons' => Maps\CRLReason::MAP,
            'id-ce-invalidityDate' => Maps\InvalidityDate::MAP,
            'id-ce-certificateIssuer' => Maps\CertificateIssuer::MAP,
            'id-ce-holdInstructionCode' => Maps\HoldInstructionCode::MAP,

            default => null,
        };
    }

    /**
     * @param 'id-ce-subjectAltName'|'id-ce-issuerAltName'|'id-ce-authorityKeyIdentifier'|'id-pe-authorityInfoAccess'|'id-ce-cRLDistributionPoints' $id
     */
    private static function getPathToIPAddress(string $id): string
    {
        return match ($id) {
            'id-ce-subjectAltName' => '*',
            'id-ce-issuerAltName' => '*',
            'id-ce-authorityKeyIdentifier' => 'authorityCertIssuer/*',
            'id-pe-authorityInfoAccess' => '*/accessLocation',
            'id-ce-cRLDistributionPoints' => '*/cRLIssuer/*',
        };
    }

    // this NEEDS to be public so that Constructed.php can call it
    public static function mapInExtensions(Constructed $ext): void
    {
        ASN1::disableCacheInvalidation();
        try {
            $extnId = "$ext[extnId]";

            $map = self::getMapping($extnId);

            $rules = [];
            switch ($extnId) {
                case 'id-ce-certificatePolicies':
                    $rules['*']['policyQualifiers']['*'] = static function (Constructed $el): void {
                        if ("$el[policyQualifierId]" === 'id-qt-unotice' && $el['qualifier'] instanceof ASN1\Element) {
                            $el['qualifier'] = ASN1::map(ASN1::decodeBER($el['qualifier']->getEncoded()), Maps\UserNotice::MAP);
                        }
                        // in theory id-qt-cps maps to Maps\CPSuri::MAP but since id-qt-cps isn't a constructed type it will have
                        // already been decoded to a string by the time it gets back around to map() and we don't want to
                        // decode it again
                    };
                    break;
                // see https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.10
                case 'id-ce-nameConstraints':
                    $rules['permittedSubtrees']['*']['base'] = static function (Choice $el): void {
                        // an address and a mask, IPv4 or IPv6; anything else stays an OCTET STRING
                        if (isset($el['iPAddress']) && in_array(strlen((string) $el['iPAddress']), [8, 32], true)) {
                            $ip = (string) $el['iPAddress'];
                            $size = strlen($ip) >> 1;
                            $mask = substr($ip, $size);
                            $ip = substr($ip, 0, $size);
                            $el['iPAddress'] = [inet_ntop($ip), inet_ntop($mask)];
                        }
                    };
                    $rules['excludedSubtrees']['*']['base'] = $rules['permittedSubtrees']['*']['base'];
                    break;
                // see https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.6
                case 'id-ce-subjectAltName':
                case 'id-ce-issuerAltName':
                case 'id-ce-authorityKeyIdentifier':
                case 'id-pe-authorityInfoAccess':
                case 'id-ce-cRLDistributionPoints':
                    $path = self::getPathToIPAddress($extnId);
                    $rule = &Arrays::subArray($rules, $path, true);
                    // pretty much every $extnId requires Choice, save for id-pe-authorityInfoAccess,
                    // which needs Constructed
                    $rule = static function (Choice|Constructed $el): void {
                        // IPv4 or IPv6; anything else stays an OCTET STRING (inet_ntop would give false)
                        if (isset($el['iPAddress']) && in_array(strlen("$el[iPAddress]"), [4, 16], true)) {
                            $el['iPAddress'] = inet_ntop("$el[iPAddress]");
                        }
                    };
                    break;
                case 'id-pe-qcStatements':
                    $rules['*'] = static function (Constructed $el): void {
                        if ("$el[statementId]" === 'id-etsi-qcs-QcLimitValue' && $el['qualifier'] instanceof ASN1\Element) {
                            $el['statementInfo'] = ASN1::map(ASN1::decodeBER($el['statementInfo']->getEncoded()), Maps\QcEuLimitValue::MAP);
                        }
                    };
            }

            if ($map === true) {
                $map = ['type' => ASN1::TYPE_ANY];
            }

            // the catch can't get this from $ext['extnValue'] since, by then, $ext['extnValue'] may be what couldn't
            // be decoded. Constructed is decoded lazily so the exception can be thrown when it's read back
            $raw = $ext['extnValue']->value;
            try {
                if (isset($map)) {
                    $ext['extnValue'] = ASN1::map(ASN1::decodeBER((string) $ext['extnValue']), $map, $rules);
                    if ($ext['extnValue'] instanceof Constructed) {
                        $ext['extnValue']->parent = $ext;
                        $ext['extnValue']->depth = $ext->depth + 1;
                        $ext['extnValue']->key = 'extnValue';
                    }
                } else {
                    $ext['extnValue'] = new Element($raw);
                }
            } catch (\Exception) {
                $ext['extnValue'] = new Element($raw);
            }
        } finally {
            ASN1::enableCacheInvalidation();
        }
    }

    /**
     * @param array<int, array{extnId: OID|string, critical?: ASN1\Types\Boolean|bool, extnValue: mixed}|Constructed|Element>|Constructed|Element $extensions
     */
    private static function mapOutExtensionsHelper(array|Constructed|Element &$extensions): void
    {
        if ($extensions instanceof Element) {
            return;
        }
        $keys = is_array($extensions) ? array_keys($extensions) : $extensions->keys();
        foreach ($keys as $i) {
            switch (true) {
                case $extensions[$i] instanceof Element:
                case $extensions[$i] instanceof Constructed && $extensions[$i]->hasEncoded():
                // an Element that an earlier call put in the OCTET STRING. the forced cache sets it apart from an
                // OctetString that's the extension's value, as the latter has a wrapping after it's been mapped out
                case $extensions[$i]['extnValue'] instanceof OctetString && $extensions[$i]['extnValue']->isCacheForced() && !$extensions[$i]['extnValue']->hasWrapping():
                    continue 2;
                // an Element is the DER encoding of the extension's value, the same as what mapInExtensionsHelper()
                // gives for an extension that it can't decode, so it goes in the OCTET STRING that extnValue is
                case $extensions[$i]['extnValue'] instanceof Element:
                    $value = &$extensions[$i]['extnValue'];
                    $value = new OctetString($value->value);
                    $value->enableForcedCache();
                    continue 2;
            }

            $unparsedTest = is_array($extensions[$i]['extnValue']) && isset($extensions[$i]['extnValue']['content']);
            $unparsedTest = $unparsedTest && $extensions[$i]['extnValue']['content'] instanceof Constructed;
            $unparsedTest = $unparsedTest && !$extensions[$i]['extnValue']['content']->hasMapping();
            if ($unparsedTest) {
                $wrapping = chr(ASN1::TYPE_OCTET_STRING) . ASN1::encodeLength($extensions[$i]['extnValue']['content']->getEncodedLength());
                $extensions[$i]['extnValue']['content']->setWrapping($wrapping);
                continue;
            }

            $id = (string) $extensions[$i]['extnId'];
            $value = &$extensions[$i]['extnValue'];

            /* [extnValue] contains the DER encoding of an ASN.1 value
               corresponding to the extension type identified by extnID */
            $map = self::getMapping($id);
            // extnValue is an OCTET STRING with the DER encoding of the extension's value in it, so an OctetString
            // for an extension whose value isn't an OCTET STRING, or that there's no mapping for, is the extnValue
            // itself. one whose value is an OCTET STRING (eg. id-ce-subjectKeyIdentifier) or ANY is that value, as it
            // is when it's decoded
            $isExtnValue = !isset($map) || is_array($map) && !in_array($map['type'], [ASN1::TYPE_OCTET_STRING, ASN1::TYPE_ANY], true);
            if ($value instanceof OctetString && $isExtnValue) {
                continue;
            }

            switch ($id) {
                case 'id-ce-subjectAltName':
                case 'id-ce-issuerAltName':
                case 'id-ce-authorityKeyIdentifier':
                case 'id-pe-authorityInfoAccess':
                case 'id-ce-cRLDistributionPoints':
                    $oldValue = $value instanceof Constructed ? $value->toArray() : $value;
                    $path = self::getPathToIPAddress($id);
                    Arrays::subArrayMapWithWildcards($value, $path, static function (Choice|Element|array $val): Choice|Element|array {
                        if ($val instanceof Element || !isset($val['iPAddress']) || $val['iPAddress'] instanceof OctetString) {
                            return $val;
                        }
                        return new Choice('iPAddress', new OctetString(inet_pton("$val[iPAddress]")));
                    });
                    break;
                case 'id-ce-nameConstraints':
                    $oldValue = $value instanceof Constructed ? $value->toArray() : $value;
                    $paths = ['permittedSubtrees/*/base', 'excludedSubtrees/*/base'];
                    foreach ($paths as $path) {
                        Arrays::subArrayMapWithWildcards($value, $path, static function (Choice|Element|array $val): Choice|Element|array {
                            // an is_array() check is done here vs the instanceof OctetString check that's done above because
                            // this extension, uniquely, has an IP address and a subnet mask that can be denoted as an array
                            if ($val instanceof Element || !isset($val['iPAddress']) || !is_array($val['iPAddress'])) {
                                return $val;
                            }
                            return new Choice('iPAddress', new OctetString(inet_pton($val['iPAddress'][0]) . inet_pton($val['iPAddress'][1])));
                        });
                    }
                    break;
                case 'id-ce-certificatePolicies':
                    $oldValue = $value instanceof Constructed ? $value->toArray() : $value;
                    $path = '*/policyQualifiers/*';
                    Arrays::subArrayMapWithWildcards($value, $path, static function (Constructed|Element|array $val): Constructed|Element|array {
                        if ($val instanceof Element || "$val[policyQualifierId]" !== 'id-qt-unotice') {
                            return $val;
                        }
                        if ($val instanceof BaseType) {
                            ASN1::encodeDER($val['qualifier'], Maps\UserNotice::MAP);
                        } else {
                            $temp = ASN1::encodeDER($val['qualifier'], Maps\UserNotice::MAP);
                            $val['qualifier'] = ASN1::map(ASN1::decodeBER($temp), Maps\UserNotice::MAP);
                        }
                        $val['qualifier']->enableForcedCache();
                        return $val;
                    });
                    break;
                case 'id-pe-qcStatements':
                    $oldValue = $value instanceof Constructed ? $value->toArray() : $value;
                    $path = '*';
                    Arrays::subArrayMapWithWildcards($value, $path, static function (Choice|Element|array $val): Choice|Element|array {
                        if ($val instanceof Element || "$val[statementId]" !== 'id-etsi-qcs-QcLimitValue') {
                            return $val;
                        }
                        if ($val instanceof BaseType) {
                            ASN1::encodeDER($val['statementInfo'], Maps\QcEuLimitValue::MAP);
                        } else {
                            $temp = ASN1::encodeDER($val['statementInfo'], Maps\QcEuLimitValue::MAP);
                            $val['statementInfo'] = ASN1::map(ASN1::decodeBER($temp), Maps\QcEuLimitValue::MAP);
                        }
                        $val['statementInfo']->enableForcedCache();
                        return $val;
                    });
            }

            if ($map === true) {
                $map = ['type' => ASN1::TYPE_ANY];
            }
            if (!isset($map)) {
                // there's no mapping to encode this extension with. getMapping() lists the supported extensions by
                // name, so one that's set by its numeric OID can end up here too
                // TODO: decide if this should throw an exception instead of silently removing the extension,
                // especially when the extension is critical
                unset($extensions[$i]);
                continue;
            } else {
                if ($value instanceof BaseType) {
                    if ($value instanceof Constructed) {
                        $value->invalidateCache();
                    }
                    ASN1::encodeDER($value, $map);
                } else {
                    $temp = ASN1::encodeDER($value, $map);
                    $value = ASN1::map(ASN1::decodeBER($temp), $map);
                }
            }

            if (isset($oldValue) && $value instanceof Constructed) {
                $value->decoded = $oldValue;
            }

            $value->setWrapping(chr(ASN1::TYPE_OCTET_STRING) . ASN1::encodeLength($value->getEncodedLength()));
            $value->enableForcedCache();
        }

        if ($extensions instanceof Constructed) {
            if (count($extensions) - 1 != $extensions->lastKey()) {
                $extensions->rekey();
            }
        } else {
            if (count($extensions) - 1 != array_key_last($extensions)) {
                $extensions = array_values($extensions);
            }
        }
    }

    private static function getExtensionCriticalValue(string $name): bool
    {
        return match ($name) {
            'id-ce-keyUsage' => true,
            'id-ce-nameConstraints' => true,
            'id-ce-policyConstraints' => true,
            'id-ce-inhibitAnyPolicy' => true,

            'id-ce-authorityKeyIdentifier' => false,
            'id-ce-subjectKeyIdentifier' => false,
            'id-ce-policyMappings' => false,
            'id-ce-issuerAltName' => false,
            'id-ce-subjectDirectoryAttributes' => false,
            // "This extension MUST NOT be marked critical" - RFC 9399, section 4.1
            'id-pe-logotype' => false,
            'id-ce-cRLDistributionPoints' => false,
            'id-ce-freshestCRL' => false,
            'id-pe-authorityInfoAccess' => false,
            'id-pe-subjectInfoAccess' => false,

            'id-ce-cRLNumber' => false,
            'id-ce-cRLReasons' => false,
            'id-ce-invalidityDate' => false,
            'id-ce-certificateIssuer' => true,

            default => false
        };
    }

    /**
     * Returns the critical extensions that are neither processed by phpseclib nor handled by the application
     *
     * "A certificate-using system MUST reject the certificate if it encounters a critical extension it does not
     *  recognize or a critical extension that contains information that it cannot process."
     *
     *  -- https://www.rfc-editor.org/rfc/rfc5280#section-4.2
     *
     * An extension that's processed but that couldn't be decoded is returned too, since it can't be processed
     *
     * @param iterable<mixed> $extensions
     * @param list<string> $processed the names of the extensions that phpseclib processes
     * @param array<string, true> $handled the OIDs of the extensions that the application handles
     * @return list<string> the names of the extensions, or their OIDs if they don't have names
     */
    private static function getUnhandledCriticalExtensionsHelper(iterable $extensions, array $processed, array $handled): array
    {
        $unhandled = [];
        foreach ($extensions as $ext) {
            $critical = $ext['critical'] ?? false;
            if (!($critical instanceof Boolean ? $critical->value : $critical)) {
                continue;
            }
            $name = (string) $ext['extnId'];
            if (isset($handled[ASN1::getOIDFromName($name)])) {
                continue;
            }
            if (!in_array($name, $processed, true) || $ext['extnValue'] instanceof Element) {
                $unhandled[] = $name;
            }
        }
        return $unhandled;
    }

    /**
     * Returns the name of an extension that's present more than once, or null if there isn't one
     *
     * "A certificate MUST NOT include more than one instance of a particular extension."
     *
     *  -- https://www.rfc-editor.org/rfc/rfc5280#section-4.2
     *
     * The extension getters only return the first instance so a second one could go unnoticed
     *
     * @param iterable<mixed> $extensions
     */
    private static function getDuplicateExtension(iterable $extensions): ?string
    {
        $seen = [];
        foreach ($extensions as $ext) {
            $name = (string) $ext['extnId'];
            $oid = ASN1::getOIDFromName($name);
            if (isset($seen[$oid])) {
                return $name;
            }
            $seen[$oid] = true;
        }
        return null;
    }

    private static function extensionMatch(string $search, OID|string $candidate): bool
    {
        if (is_string($candidate)) {
            $candidate = new OID($candidate);
        }
        if ($candidate->value == $search) {
            return true;
        }
        return isset($candidate->name) && $candidate->name == $search;
    }
}
