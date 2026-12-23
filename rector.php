<?php

declare(strict_types=1);

use Rector\Config\RectorConfig;

return RectorConfig::configure()
    ->withPaths([
        __DIR__ . '/phpseclib',
        __DIR__ . '/tests',
    ])
    ->withRules([
        \Rector\CodeQuality\Rector\Assign\CombinedAssignRector::class,
        \Rector\CodeQuality\Rector\BooleanAnd\RepeatedAndNotEqualToNotInArrayRector::class,
        \Rector\CodeQuality\Rector\Class_\ConvertStaticToSelfRector::class,
        \Rector\CodeQuality\Rector\Empty_\SimplifyEmptyCheckOnEmptyArrayRector::class,
        \Rector\CodeQuality\Rector\Equal\UseIdenticalOverEqualWithSameTypeRector::class,
        \Rector\CodeQuality\Rector\FunctionLike\SimplifyUselessVariableRector::class,
        \Rector\CodeQuality\Rector\Identical\SimplifyArraySearchRector::class,
        \Rector\CodeQuality\Rector\Identical\StrlenZeroToIdenticalEmptyStringRector::class,
        \Rector\CodeQuality\Rector\If_\SimplifyIfReturnBoolRector::class,
        \Rector\CodeQuality\Rector\Isset_\IssetOnPropertyObjectToPropertyExistsRector::class,
        \Rector\CodeQuality\Rector\Switch_\SingularSwitchToIfRector::class,
        \Rector\CodingStyle\Rector\FuncCall\ClosureFromCallableToFirstClassCallableRector::class,
        \Rector\CodingStyle\Rector\FuncCall\StrictArraySearchRector::class,
        \Rector\CodingStyle\Rector\FuncCall\StrictInArrayRector::class,
        \Rector\CodingStyle\Rector\String_\SimplifyQuoteEscapeRector::class,
        \Rector\DeadCode\Rector\Assign\RemoveUnusedVariableAssignRector::class,
        \Rector\DeadCode\Rector\Cast\RecastingRemovalRector::class,
        \Rector\DeadCode\Rector\ClassMethod\RemoveUselessParamTagRector::class,
        \Rector\DeadCode\Rector\ClassMethod\RemoveUselessReturnTagRector::class,
        \Rector\DeadCode\Rector\Property\RemoveUselessVarTagRector::class,
        \Rector\DeadCode\Rector\Switch_\RemoveDuplicatedCaseInSwitchRector::class,
        \Rector\Php70\Rector\MethodCall\ThisCallOnStaticMethodToStaticCallRector::class,
        \Rector\Php70\Rector\Variable\WrapVariableVariableNameInCurlyBracesRector::class,
        \Rector\Php80\Rector\FuncCall\ClassOnObjectRector::class,
        \Rector\Php80\Rector\Identical\StrStartsWithRector::class,
        \Rector\PHPUnit\CodeQuality\Rector\MethodCall\AssertEqualsToSameRector::class,
        \Rector\PHPUnit\CodeQuality\Rector\StmtsAwareInterface\DeclareStrictTypesTestsRector::class,
        \Rector\Privatization\Rector\Class_\FinalizeTestCaseClassRector::class,
        \Rector\Privatization\Rector\ClassMethod\PrivatizeFinalClassMethodRector::class,
        \Rector\TypeDeclaration\Rector\ArrowFunction\AddArrowFunctionReturnTypeRector::class,
        \Rector\TypeDeclaration\Rector\ClassMethod\AddMethodCallBasedStrictParamTypeRector::class,
        \Rector\TypeDeclaration\Rector\ClassMethod\AddReturnDocblockForScalarArrayFromAssignsRector::class,
        \Rector\TypeDeclaration\Rector\FunctionLike\AddClosureParamTypeForArrayMapRector::class,
        \Rector\TypeDeclaration\Rector\Property\TypedPropertyFromAssignsRector::class,
        \Rector\TypeDeclarationDocblocks\Rector\ClassMethod\AddReturnDocblockForCommonObjectDenominatorRector::class,
        \Rector\TypeDeclarationDocblocks\Rector\ClassMethod\DocblockGetterReturnArrayFromPropertyDocblockVarRector::class,
        \Rector\TypeDeclarationDocblocks\Rector\Property\MergePhpstanDocTagIntoNativeRector::class,
    ])
    ->withSkip([
        // compound assignment is not allowed on string offsets
        \Rector\CodeQuality\Rector\Assign\CombinedAssignRector::class => [
            __DIR__ . '/phpseclib/Crypt/EC/Curves/Curve448.php',
            __DIR__ . '/phpseclib/Crypt/EC/Curves/Ed25519.php',
            __DIR__ . '/phpseclib/Crypt/EC/Curves/Ed448.php',
            __DIR__ . '/phpseclib/Crypt/EC/Formats/Keys/Common.php',
            __DIR__ . '/phpseclib/Crypt/Hash.php',
            __DIR__ . '/phpseclib/File/ASN1.php',
            __DIR__ . '/phpseclib/Math/BinaryField.php',
        ],
        // the properties can be uninitialized or unset(), and PHPStan doesn't see validateSignature() set X509's $issuer
        \Rector\CodeQuality\Rector\Isset_\IssetOnPropertyObjectToPropertyExistsRector::class => [
            __DIR__ . '/phpseclib/File/ASN1/Constructed.php',
            __DIR__ . '/phpseclib/File/CMS/SignedData.php',
            __DIR__ . '/phpseclib/File/X509.php',
            __DIR__ . '/phpseclib/Net/SFTP/Stream.php',
        ],
        // drops the commented out cases and the PHPStan ignore
        \Rector\CodeQuality\Rector\Switch_\SingularSwitchToIfRector::class => [
            __DIR__ . '/phpseclib/Crypt/Common/Formats/Keys/PKCS8.php',
            __DIR__ . '/phpseclib/File/CMS/EncryptedData.php',
            __DIR__ . '/phpseclib/File/CMS/SignedData.php',
        ],
        // the ASN1 mapping values are mixed
        \Rector\CodingStyle\Rector\FuncCall\StrictArraySearchRector::class => [
            __DIR__ . '/phpseclib/File/ASN1.php',
            __DIR__ . '/phpseclib/File/ASN1/Constructed.php',
        ],
        // mixed quotes in eval() code
        \Rector\CodingStyle\Rector\String_\SimplifyQuoteEscapeRector::class => [
            __DIR__ . '/phpseclib/Math/BigInteger/Engines/BCMath/Reductions/EvalBarrett.php',
        ],
        // the variables are used in eval() code or in the commented out line
        \Rector\DeadCode\Rector\Assign\RemoveUnusedVariableAssignRector::class => [
            __DIR__ . '/phpseclib/Math/BigInteger/Engines/Engine.php',
            __DIR__ . '/tests/Unit/File/CMS/SignedDataTest.php',
        ],
        // the casts keep the types for PHPStan
        \Rector\DeadCode\Rector\Cast\RecastingRemovalRector::class => [
            __DIR__ . '/phpseclib/Crypt/Common/SymmetricKey.php',
            __DIR__ . '/phpseclib/File/ASN1.php',
            __DIR__ . '/tests/Unit/File/X509/LogotypeTest.php',
        ],
        // @return static is more precise than the native type
        \Rector\DeadCode\Rector\ClassMethod\RemoveUselessReturnTagRector::class => [
            __DIR__ . '/phpseclib/Crypt/Common/PrivateKey.php',
            __DIR__ . '/phpseclib/Math/BigInteger/Engines/Engine.php',
            __DIR__ . '/phpseclib/Math/BigInteger/Engines/PHP.php',
        ],
        // PHPStan reports a repeated assertSame() on the same call as unresolvable type
        \Rector\PHPUnit\CodeQuality\Rector\MethodCall\AssertEqualsToSameRector::class => [
            __DIR__ . '/tests/Functional/Net/SSH2Test.php',
        ],
    ]);
