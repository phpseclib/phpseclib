<?php

/**
 * XML Formatted EC Key Handler
 *
 * More info:
 *
 * https://www.w3.org/TR/xmldsig-core/#sec-ECKeyValue
 * http://en.wikipedia.org/wiki/XML_Signature
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2018-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\EC\Formats\Keys;

use DOMDocument;
use DOMNode;
use DOMNodeList;
use DOMXPath;
use SensitiveParameter;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\EC\BaseCurves\{
    Base as BaseCurve,
    Binary as BinaryCurve,
    Montgomery as MontgomeryCurve,
    Prime as PrimeCurve,
    TwistedEdwards as TwistedEdwardsCurve
};
use phpseclib4\Exception\{
    BadConfigurationException,
    UnexpectedValueException,
    UnsupportedCurveException,
    UnsupportedValueException
};
use phpseclib4\File\ASN1\OIDs\Curves;
use phpseclib4\Math\BigInteger;
use phpseclib4\Math\Common\FiniteField\Integer;

use function array_search;
use function class_exists;
use function explode;
use function libxml_get_last_error;
use function libxml_use_internal_errors;
use function preg_replace;
use function str_replace;
use function str_starts_with;
use function strtolower;
use function strtoupper;

/**
 * XML Formatted EC Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class XML
{
    use Common;

    /**
     * Default namespace
     */
    private static string $namespace;

    /**
     * Flag for using RFC4050 syntax
     */
    private static bool $rfc4050 = false;

    /**
     * Break a public or private key down into its constituent components
     *
     * @return array{
     *     curve: BaseCurve,
     *     QA: list<Integer>,
     * }
     */
    public static function load(
        #[SensitiveParameter] string $key,
        #[SensitiveParameter] ?string $password = null
    ): array {
        self::initialize_static_variables();

        if (!class_exists('DOMDocument')) {
            throw new BadConfigurationException('The dom extension is not setup correctly on this system');
        }

        $use_errors = libxml_use_internal_errors(true);

        if (!str_starts_with($key, '<?xml')) {
            $key = '<xml>' . $key . '</xml>';
        }

        $temp = self::isolateNamespace($key, 'http://www.w3.org/2009/xmldsig11#');
        if ($temp) {
            $key = $temp;
        }

        $temp = self::isolateNamespace($key, 'http://www.w3.org/2001/04/xmldsig-more#');
        if ($temp) {
            $key = $temp;
        }

        $dom = new DOMDocument();

        if (!$dom->loadXML($key)) {
            $e = libxml_get_last_error();
            $message = 'Error loading XML - ' . $e->message;
            libxml_use_internal_errors($use_errors);
            throw new UnexpectedValueException($message, $e->code);
        }
        // entities declared in a DOCTYPE are expanded, without limit, when a node's text is read
        if ($dom->doctype) {
            libxml_use_internal_errors($use_errors);
            throw new UnsupportedValueException('XML keys with a DOCTYPE are not supported');
        }
        $xpath = new DOMXPath($dom);
        libxml_use_internal_errors($use_errors);
        $curve = self::loadCurveByParam($xpath);

        $pubkey = self::query($xpath, 'publickey', 'Exactly one Public Key must be present');

        $QA = self::query($xpath, 'ecdsakeyvalue')->length ?
            self::extractPointRFC4050($xpath, $curve) :
            self::extractPoint("\0" . $pubkey, $curve);

        libxml_use_internal_errors($use_errors);

        return ['curve' => $curve, 'QA' => $QA];
    }

    /**
     * Case-insensitive xpath query
     *
     * @return ($error is null ? DOMNodeList<DOMNode> : string)
     */
    private static function query(
        DOMXPath $xpath,
        string $name,
        ?string $error = null,
        bool $decode = true
    ): DOMNodeList|string {
        $query = '/';
        $names = explode('/', $name);
        foreach ($names as $name) {
            $query .= "/*[translate(local-name(), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='$name']";
        }
        $result = $xpath->query($query);
        if (!isset($error)) {
            return $result;
        }

        if ($result->length != 1) {
            throw new UnexpectedValueException($error);
        }
        return $decode ? self::decodeValue($result->item(0)->textContent) : $result->item(0)->textContent;
    }

    /**
     * Finds the first element in the relevant namespace, strips the namespacing and returns the XML for that element.
     */
    private static function isolateNamespace(string $xml, string $ns): ?string
    {
        $dom = new DOMDocument();
        if (!$dom->loadXML($xml) || $dom->doctype) {
            return null;
        }
        $xpath = new DOMXPath($dom);
        $nodes = $xpath->query("//*[namespace::*[.='$ns'] and not(../namespace::*[.='$ns'])]");
        if (!$nodes->length) {
            return null;
        }
        $node = $nodes->item(0);
        $ns_name = $node->lookupPrefix($ns);
        if ($ns_name) {
            $node->removeAttributeNS($ns, $ns_name); // @phpstan-ignore method.notFound (XPath selects elements; DOM list typing is broader)
        }
        return $dom->saveXML($node);
    }

    /**
     * Decodes the value
     */
    private static function decodeValue(string $value): string
    {
        return Strings::base64_decode(str_replace(["\r", "\n", ' ', "\t"], '', $value));
    }

    /**
     * Extract points from an XML document
     *
     * @return array{Integer, Integer}
     */
    private static function extractPointRFC4050(DOMXPath $xpath, BaseCurve $curve): array
    {
        $x = self::query($xpath, 'publickey/x');
        $y = self::query($xpath, 'publickey/y');
        if ($x->length !== 1 || !$x->item(0)->hasAttribute('Value')) { // @phpstan-ignore method.notFound (XPath selects the X element; DOM list typing is broader)
            throw new UnexpectedValueException('Exactly one Public Key / X coordinate must be present');
        }
        if ($y->length !== 1 || !$y->item(0)->hasAttribute('Value')) { // @phpstan-ignore method.notFound (XPath selects the Y element; DOM list typing is broader)
            throw new UnexpectedValueException('Exactly one Public Key / Y coordinate must be present');
        }
        $point = [
            self::decodeCoordinateRFC4050($curve, $x->item(0)->getAttribute('Value')), // @phpstan-ignore method.notFound (XPath selects the X element; DOM list typing is broader)
            self::decodeCoordinateRFC4050($curve, $y->item(0)->getAttribute('Value')), // @phpstan-ignore method.notFound (XPath selects the Y element; DOM list typing is broader)
        ];
        // @phpstan-ignore method.notFound (XML's private loaders construct Prime curves or named Prime/Binary curves from the fixed OID table; these implement verifyPoint().)
        if (!$curve->verifyPoint($point)) {
            throw new UnexpectedValueException('Unable to verify that point exists on curve');
        }
        return $point;
    }

    /**
     * Decodes an RFC4050 coordinate
     *
     * Per RFC4050 section 3.4.3, prime field elements are encoded as integers and characteristic-two field elements
     * as octet strings (xs:hexBinary)
     */
    private static function decodeCoordinateRFC4050(BaseCurve $curve, string $value): Integer
    {
        if (!$curve instanceof BinaryCurve) {
            return $curve->convertInteger(new BigInteger($value));
        }
        $result = $curve->convertInteger(new BigInteger($value, 16));
        if (strtolower($value) !== $result->toHex()) {
            throw new UnexpectedValueException('Coordinates for binary curves must be hex encoded octet strings as long as the field');
        }
        return $result;
    }

    /**
     * Returns an instance of BaseCurve based
     * on the curve parameters
     */
    private static function loadCurveByParam(DOMXPath $xpath): BaseCurve
    {
        $namedCurve = self::query($xpath, 'namedcurve');
        if ($namedCurve->length > 1) {
            throw new UnexpectedValueException('Exactly one NamedCurve must be present');
        }
        if ($namedCurve->length === 1) {
            // XML Signature 1.1 uses the URI attribute whereas RFC4050 uses URN
            $namedCurve = $namedCurve->item(0);
            $attribute = $namedCurve->hasAttribute('URI') ? 'URI' : 'URN'; // @phpstan-ignore method.notFound (XPath selects the NamedCurve element; DOM list typing is broader)
            $oid = $namedCurve->getAttribute($attribute); // @phpstan-ignore method.notFound (XPath selects the NamedCurve element; DOM list typing is broader)
            $oid = preg_replace('#[^\d.]#', '', $oid);
            $name = array_search($oid, Curves::OIDs, true);
            if ($name === false) {
                throw new UnsupportedCurveException('Curve with OID of ' . $oid . ' is not supported');
            }

            $curve = '\phpseclib4\Crypt\EC\Curves\\' . $name;
            if (!class_exists($curve)) {
                throw new UnsupportedCurveException('Named Curve of ' . $name . ' is not supported');
            }
            return new $curve();
        }

        $params = self::query($xpath, 'explicitparams');
        if ($params->length) {
            return self::loadCurveByParamRFC4050($xpath);
        }

        self::query($xpath, 'ecparameters', 'Exactly one ECParameters must be present', false);

        $fieldTypes = [
            'prime-field' => ['fieldid/prime/p'],
            'gnb' => ['fieldid/gnb/m'],
            'tnb' => ['fieldid/tnb/k'],
            'pnb' => ['fieldid/pnb/k1', 'fieldid/pnb/k2', 'fieldid/pnb/k3'],
            'unknown' => [],
        ];

        $values = [];
        foreach ($fieldTypes as $type => $queries) {
            foreach ($queries as $query) {
                $result = self::query($xpath, $query);
                if (!$result->length) {
                    continue 2;
                }
                $param = preg_replace('#.*/#', '', $query);
                if ($result->length > 1) {
                    throw new UnexpectedValueException('Exactly one ' . strtoupper($param) . ' must be present');
                }
                $values[$param] = self::decodeValue($result->item(0)->textContent);
            }
            break;
        }

        $a = self::query($xpath, 'curve/a', 'Exactly one A coefficient must be present');
        $b = self::query($xpath, 'curve/b', 'Exactly one B coefficient must be present');
        $base = self::query($xpath, 'base', 'Exactly one Base point must be present');
        $order = self::query($xpath, 'order', 'Exactly one Order must be present');

        switch ($type) {
            case 'prime-field':
                $p = new BigInteger($values['p'], 256);
                $order = new BigInteger($order, 256);
                self::checkCurveSize($p->getLength(), $order);
                $curve = new PrimeCurve();
                $curve->setModulo($p);
                $curve->setCoefficients(
                    new BigInteger($a, 256),
                    new BigInteger($b, 256)
                );
                $point = self::extractPoint("\0" . $base, $curve);
                if ($point === []) {
                    throw new UnexpectedValueException('The base point is the point at infinity');
                }
                $curve->setBasePoint(...$point);
                $curve->setOrder($order);
                return $curve;
            case 'gnb':
            case 'tnb':
            case 'pnb':
            default:
                throw new UnsupportedCurveException('Field Type of ' . $type . ' is not supported');
        }
    }

    /**
     * Returns an instance of BaseCurve based
     * on the curve parameters
     */
    private static function loadCurveByParamRFC4050(DOMXPath $xpath): BaseCurve
    {
        $fieldTypes = [
            'prime-field' => ['primefieldparamstype/p'],
            'unknown' => [],
        ];

        $values = [];
        foreach ($fieldTypes as $type => $queries) {
            foreach ($queries as $query) {
                $result = self::query($xpath, $query);
                if (!$result->length) {
                    continue 2;
                }
                $param = preg_replace('#.*/#', '', $query);
                if ($result->length > 1) {
                    throw new UnexpectedValueException('Exactly one ' . strtoupper($param) . ' must be present');
                }
                $values[$param] = $result->item(0)->textContent;
            }
            break;
        }

        $a = self::query($xpath, 'curveparamstype/a', 'Exactly one A coefficient must be present', false);
        $b = self::query($xpath, 'curveparamstype/b', 'Exactly one B coefficient must be present', false);
        $x = self::query($xpath, 'basepointparams/basepoint/ecpointtype/x', 'Exactly one Base Point X must be present', false);
        $y = self::query($xpath, 'basepointparams/basepoint/ecpointtype/y', 'Exactly one Base Point Y must be present', false);
        $order = self::query($xpath, 'order', 'Exactly one Order must be present', false);

        switch ($type) {
            case 'prime-field':
                $p = new BigInteger(str_replace(["\r", "\n", ' ', "\t"], '', $values['p']));
                $order = new BigInteger(str_replace(["\r", "\n", ' ', "\t"], '', $order));
                self::checkCurveSize($p->getLength(), $order);

                $curve = new PrimeCurve();
                $curve->setModulo($p);

                $a = str_replace(["\r", "\n", ' ', "\t"], '', $a);
                $b = str_replace(["\r", "\n", ' ', "\t"], '', $b);
                $curve->setCoefficients(
                    new BigInteger($a),
                    new BigInteger($b)
                );

                $x = str_replace(["\r", "\n", ' ', "\t"], '', $x);
                $y = str_replace(["\r", "\n", ' ', "\t"], '', $y);
                $curve->setBasePoint(
                    new BigInteger($x),
                    new BigInteger($y)
                );

                $curve->setOrder($order);
                return $curve;
            default:
                throw new UnsupportedCurveException('Field Type of ' . $type . ' is not supported');
        }
    }

    /**
     * Sets the namespace. dsig11 is the most common one.
     *
     * Set to null to unset. Used only for creating public keys.
     */
    public static function setNamespace(string $namespace): void
    {
        self::$namespace = $namespace;
    }

    /**
     * Uses the XML syntax specified in https://tools.ietf.org/html/rfc4050
     */
    public static function enableRFC4050Syntax(): void
    {
        self::$rfc4050 = true;
    }

    /**
     * Uses the XML syntax specified in https://www.w3.org/TR/xmldsig-core/#sec-ECParameters
     */
    public static function disableRFC4050Syntax(): void
    {
        self::$rfc4050 = false;
    }

    /**
     * Convert a public key to the appropriate format
     *
     * @param Integer[] $publicKey
     * @param array{namedCurve?: bool, ...} $options
     */
    public static function savePublicKey(BaseCurve $curve, array $publicKey, array $options = []): string
    {
        self::initialize_static_variables();

        if ($curve instanceof TwistedEdwardsCurve || $curve instanceof MontgomeryCurve) {
            throw new UnsupportedCurveException('TwistedEdwards and Montgomery Curves are not supported');
        }

        if (empty(self::$namespace)) {
            $pre = $post = '';
        } else {
            $pre = self::$namespace . ':';
            $post = ':' . self::$namespace;
        }

        if (self::$rfc4050) {
            // per RFC4050 section 3.4.3, prime field elements are encoded as integers and characteristic-two field
            // elements as octet strings (xs:hexBinary)
            if ($curve instanceof BinaryCurve) {
                $publicKey = [$publicKey[0]->toHex(), $publicKey[1]->toHex()];
            }
            return '<' . $pre . 'ECDSAKeyValue xmlns' . $post . '="http://www.w3.org/2001/04/xmldsig-more#">' . "\r\n" .
                   self::encodeXMLParameters($curve, $pre, $options) . "\r\n" .
                   '<' . $pre . 'PublicKey>' . "\r\n" .
                   '<' . $pre . 'X Value="' . $publicKey[0] . '" />' . "\r\n" .
                   '<' . $pre . 'Y Value="' . $publicKey[1] . '" />' . "\r\n" .
                   '</' . $pre . 'PublicKey>' . "\r\n" .
                   '</' . $pre . 'ECDSAKeyValue>';
        }

        $publicKey = "\4" . $publicKey[0]->toBytes() . $publicKey[1]->toBytes();

        return '<' . $pre . 'ECKeyValue xmlns' . $post . '="http://www.w3.org/2009/xmldsig11#">' . "\r\n" .
               self::encodeXMLParameters($curve, $pre, $options) . "\r\n" .
               '<' . $pre . 'PublicKey>' . Strings::base64_encode($publicKey) . '</' . $pre . 'PublicKey>' . "\r\n" .
               '</' . $pre . 'ECKeyValue>';
    }

    /**
     * Encode Parameters
     *
     * @param array{namedCurve?: bool, ...} $options
     */
    private static function encodeXMLParameters(BaseCurve $curve, string $pre, array $options = []): string
    {
        $result = self::encodeParameters($curve, true, $options);

        if (isset($result['namedCurve'])) {
            $namedCurve = '<' . $pre . 'NamedCurve URI="urn:oid:' . Curves::OIDs[$result['namedCurve']] . '" />';
            return self::$rfc4050 ?
                '<DomainParameters>' . str_replace('URI', 'URN', $namedCurve) . '</DomainParameters>' :
                $namedCurve;
        }

        if (self::$rfc4050) {
            $xml = '<' . $pre . 'ExplicitParams>' . "\r\n" .
                  '<' . $pre . 'FieldParams>' . "\r\n";
            $temp = $result['specifiedCurve'];
            switch ($temp['fieldID']['fieldType']) {
                case 'prime-field':
                    $xml .= '<' . $pre . 'PrimeFieldParamsType>' . "\r\n" .
                           '<' . $pre . 'P>' . $temp['fieldID']['parameters'] . '</' . $pre . 'P>' . "\r\n" .
                           '</' . $pre . 'PrimeFieldParamsType>' . "\r\n";
                    // encodeParameters emits explicit prime-field parameters only for PrimeCurve instances.
                    /** @var PrimeCurve $curve */
                    $a = $curve->getA();
                    $b = $curve->getB();
                    [$x, $y] = $curve->getBasePoint();
                    break;
                default:
                    throw new UnsupportedCurveException('Field Type of ' . $temp['fieldID']['fieldType'] . ' is not supported');
            }
            $xml .= '</' . $pre . 'FieldParams>' . "\r\n" .
                   '<' . $pre . 'CurveParamsType>' . "\r\n" .
                   '<' . $pre . 'A>' . $a . '</' . $pre . 'A>' . "\r\n" .
                   '<' . $pre . 'B>' . $b . '</' . $pre . 'B>' . "\r\n" .
                   '</' . $pre . 'CurveParamsType>' . "\r\n" .
                   '<' . $pre . 'BasePointParams>' . "\r\n" .
                   '<' . $pre . 'BasePoint>' . "\r\n" .
                   '<' . $pre . 'ECPointType>' . "\r\n" .
                   '<' . $pre . 'X>' . $x . '</' . $pre . 'X>' . "\r\n" .
                   '<' . $pre . 'Y>' . $y . '</' . $pre . 'Y>' . "\r\n" .
                   '</' . $pre . 'ECPointType>' . "\r\n" .
                   '</' . $pre . 'BasePoint>' . "\r\n" .
                   '<' . $pre . 'Order>' . $curve->getOrder() . '</' . $pre . 'Order>' . "\r\n" .
                   '</' . $pre . 'BasePointParams>' . "\r\n" .
                   '</' . $pre . 'ExplicitParams>' . "\r\n";

            return $xml;
        }

        if (isset($result['specifiedCurve'])) {
            $xml = '<' . $pre . 'ECParameters>' . "\r\n" .
                   '<' . $pre . 'FieldID>' . "\r\n";
            $temp = $result['specifiedCurve'];
            switch ($temp['fieldID']['fieldType']) {
                case 'prime-field':
                    $xml .= '<' . $pre . 'Prime>' . "\r\n" .
                           '<' . $pre . 'P>' . Strings::base64_encode($temp['fieldID']['parameters']->toBytes()) . '</' . $pre . 'P>' . "\r\n" .
                           '</' . $pre . 'Prime>' . "\r\n" ;
                    break;
                default:
                    throw new UnsupportedCurveException('Field Type of ' . $temp['fieldID']['fieldType'] . ' is not supported');
            }
            $xml .= '</' . $pre . 'FieldID>' . "\r\n" .
                   '<' . $pre . 'Curve>' . "\r\n" .
                   '<' . $pre . 'A>' . Strings::base64_encode($temp['curve']['a']) . '</' . $pre . 'A>' . "\r\n" .
                   '<' . $pre . 'B>' . Strings::base64_encode($temp['curve']['b']) . '</' . $pre . 'B>' . "\r\n" .
                   '</' . $pre . 'Curve>' . "\r\n" .
                   '<' . $pre . 'Base>' . Strings::base64_encode($temp['base']) . '</' . $pre . 'Base>' . "\r\n" .
                   '<' . $pre . 'Order>' . Strings::base64_encode($temp['order']->toBytes()) . '</' . $pre . 'Order>' . "\r\n" .
                   '</' . $pre . 'ECParameters>';
            return $xml;
        }

        throw new UnsupportedValueException('Only named and specified curves are supported.');
    }
}
