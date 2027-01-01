<?php

/**
 * Why X509::validateSignature() or CRL::validateSignature() returned false
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\File\Common;

enum ValidationErrorReason: string
{
    /** The issuer isn't in the CA store and couldn't be downloaded, or what was downloaded isn't usable */
    case IssuerNotFound = 'issuer_not_found';
    /** The certificate is self-signed and isn't in the CA store. See validateSignature(false) */
    case SelfSigned = 'self_signed';
    /** The signature doesn't verify with the issuer's public key */
    case InvalidSignature = 'invalid_signature';
    /** The target validation date is before notBefore */
    case NotYetValid = 'not_yet_valid';
    /** The target validation date is after notAfter */
    case Expired = 'expired';
    /** The CRL lookup callback says the certificate is revoked */
    case Revoked = 'revoked';
    /** The certificate's CRL distribution points extension couldn't be decoded */
    case RevocationStatusUnknown = 'revocation_status_unknown';
    /** A critical extension that isn't processed. See X509::addHandledCriticalExtension() */
    case UnhandledCriticalExtension = 'unhandled_critical_extension';
    /** An extension that's present more than once */
    case DuplicateExtension = 'duplicate_extension';
    /** An extension that validation depends on couldn't be decoded */
    case UndecodableExtension = 'undecodable_extension';
    /** An issuer's path length constraint is exceeded */
    case PathLengthExceeded = 'path_length_exceeded';
    /** A name isn't permitted, or is excluded, by an issuer's name constraints */
    case NameConstraintViolation = 'name_constraint_violation';
    /** The chain of downloaded issuers is longer than X509::setRecurLimit() allows */
    case RecursionLimitReached = 'recursion_limit_reached';

    public function getDescription(): string
    {
        return match ($this) {
            self::IssuerNotFound => 'Unable to find the issuer',
            self::SelfSigned => "The certificate is self-signed and isn't in the CA store",
            self::InvalidSignature => 'The signature is invalid',
            self::NotYetValid => "The certificate isn't valid yet",
            self::Expired => 'The certificate has expired',
            self::Revoked => 'The certificate has been revoked',
            self::RevocationStatusUnknown => 'Unable to check whether or not the certificate has been revoked',
            self::UnhandledCriticalExtension => 'Unhandled critical extension',
            self::DuplicateExtension => 'Duplicate extension',
            self::UndecodableExtension => 'Undecodable extension',
            self::PathLengthExceeded => 'The path length constraint is exceeded',
            self::NameConstraintViolation => 'A name violates the name constraints',
            self::RecursionLimitReached => 'Too many issuers had to be downloaded',
        };
    }
}
