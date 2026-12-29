<?php

declare(strict_types=1);

use Rector\CodeQuality\Rector\Assign\CombinedAssignRector;
use Rector\CodeQuality\Rector\BooleanAnd\RepeatedAndNotEqualToNotInArrayRector;
use Rector\CodeQuality\Rector\Class_\ConvertStaticToSelfRector;
use Rector\CodeQuality\Rector\Empty_\SimplifyEmptyCheckOnEmptyArrayRector;
use Rector\CodeQuality\Rector\Equal\UseIdenticalOverEqualWithSameTypeRector;
use Rector\CodeQuality\Rector\FunctionLike\SimplifyUselessVariableRector;
use Rector\CodeQuality\Rector\Identical\SimplifyArraySearchRector;
use Rector\CodeQuality\Rector\Identical\SimplifyBoolIdenticalTrueRector;
use Rector\CodeQuality\Rector\Identical\StrlenZeroToIdenticalEmptyStringRector;
use Rector\CodeQuality\Rector\If_\ArrayExplicitBoolCompareRector;
use Rector\CodeQuality\Rector\If_\SimplifyIfReturnBoolRector;
use Rector\CodeQuality\Rector\Isset_\IssetOnPropertyObjectToPropertyExistsRector;
use Rector\CodeQuality\Rector\Switch_\SingularSwitchToIfRector;
use Rector\CodingStyle\Rector\Assign\SplitDoubleAssignRector;
use Rector\CodingStyle\Rector\FuncCall\ClosureFromCallableToFirstClassCallableRector;
use Rector\CodingStyle\Rector\FuncCall\FunctionFirstClassCallableRector;
use Rector\CodingStyle\Rector\FuncCall\StrictArraySearchRector;
use Rector\CodingStyle\Rector\FuncCall\StrictInArrayRector;
use Rector\CodingStyle\Rector\String_\SimplifyQuoteEscapeRector;
use Rector\Config\RectorConfig;
use Rector\DeadCode\Rector\Assign\RemoveUnusedVariableAssignRector;
use Rector\DeadCode\Rector\Cast\RecastingRemovalRector;
use Rector\DeadCode\Rector\ClassMethod\RemoveUselessParamTagRector;
use Rector\DeadCode\Rector\ClassMethod\RemoveUselessReturnTagRector;
use Rector\DeadCode\Rector\Property\RemoveUselessVarTagRector;
use Rector\DeadCode\Rector\Stmt\RemoveConditionExactReturnRector;
use Rector\DeadCode\Rector\Switch_\RemoveDuplicatedCaseInSwitchRector;
use Rector\DeadCode\Rector\Ternary\TernaryToBooleanOrFalseToBooleanAndRector;
use Rector\Php70\Rector\MethodCall\ThisCallOnStaticMethodToStaticCallRector;
use Rector\Php70\Rector\StmtsAwareInterface\IfIssetToCoalescingRector;
use Rector\Php70\Rector\Variable\WrapVariableVariableNameInCurlyBracesRector;
use Rector\Php71\Rector\List_\ListToArrayDestructRector;
use Rector\Php74\Rector\Closure\ClosureToArrowFunctionRector;
use Rector\Php74\Rector\If_\IfToNullCoalescingAssignRector;
use Rector\Php80\Rector\Catch_\RemoveUnusedVariableInCatchRector;
use Rector\Php80\Rector\Class_\StringableForToStringRector;
use Rector\Php80\Rector\FuncCall\ClassOnObjectRector;
use Rector\Php80\Rector\Identical\StrStartsWithRector;
use Rector\Php80\Rector\Switch_\ChangeSwitchToMatchRector;
use Rector\PHPUnit\CodeQuality\Rector\Class_\PreferPHPUnitThisCallRector;
use Rector\PHPUnit\CodeQuality\Rector\ClassMethod\DataProviderArrayItemsNewLinedRector;
use Rector\PHPUnit\CodeQuality\Rector\MethodCall\AssertEqualsToSameRector;
use Rector\PHPUnit\CodeQuality\Rector\StmtsAwareInterface\DeclareStrictTypesTestsRector;
use Rector\Privatization\Rector\Class_\FinalizeTestCaseClassRector;
use Rector\Privatization\Rector\ClassMethod\PrivatizeFinalClassMethodRector;
use Rector\Privatization\Rector\Property\PrivatizeFinalClassPropertyRector;
use Rector\TypeDeclaration\Rector\ArrowFunction\AddArrowFunctionReturnTypeRector;
use Rector\TypeDeclaration\Rector\ClassMethod\AddMethodCallBasedStrictParamTypeRector;
use Rector\TypeDeclaration\Rector\ClassMethod\AddReturnDocblockForScalarArrayFromAssignsRector;
use Rector\TypeDeclaration\Rector\FunctionLike\AddClosureParamTypeForArrayMapRector;
use Rector\TypeDeclaration\Rector\Property\TypedPropertyFromAssignsRector;
use Rector\TypeDeclarationDocblocks\Rector\ClassMethod\AddReturnDocblockForCommonObjectDenominatorRector;
use Rector\TypeDeclarationDocblocks\Rector\ClassMethod\DocblockGetterReturnArrayFromPropertyDocblockVarRector;
use Rector\TypeDeclarationDocblocks\Rector\ClassMethod\DocblockReturnArrayFromDirectArrayInstanceRector;
use Rector\TypeDeclarationDocblocks\Rector\Property\MergePhpstanDocTagIntoNativeRector;

return RectorConfig::configure()
    ->withPaths([
        __DIR__ . '/phpseclib',
        __DIR__ . '/tests',
    ])
    ->withImportNames(importShortClasses: false)
    ->withRules([
        CombinedAssignRector::class,
        RepeatedAndNotEqualToNotInArrayRector::class,
        ConvertStaticToSelfRector::class,
        SimplifyEmptyCheckOnEmptyArrayRector::class,
        UseIdenticalOverEqualWithSameTypeRector::class,
        SimplifyUselessVariableRector::class,
        SimplifyArraySearchRector::class,
        SimplifyBoolIdenticalTrueRector::class,
        StrlenZeroToIdenticalEmptyStringRector::class,
        ArrayExplicitBoolCompareRector::class,
        SimplifyIfReturnBoolRector::class,
        IssetOnPropertyObjectToPropertyExistsRector::class,
        SingularSwitchToIfRector::class,
        SplitDoubleAssignRector::class,
        ClosureFromCallableToFirstClassCallableRector::class,
        FunctionFirstClassCallableRector::class,
        StrictArraySearchRector::class,
        StrictInArrayRector::class,
        SimplifyQuoteEscapeRector::class,
        RemoveUnusedVariableAssignRector::class,
        RecastingRemovalRector::class,
        RemoveUselessParamTagRector::class,
        RemoveUselessReturnTagRector::class,
        RemoveUselessVarTagRector::class,
        RemoveConditionExactReturnRector::class,
        RemoveDuplicatedCaseInSwitchRector::class,
        TernaryToBooleanOrFalseToBooleanAndRector::class,
        ThisCallOnStaticMethodToStaticCallRector::class,
        IfIssetToCoalescingRector::class,
        WrapVariableVariableNameInCurlyBracesRector::class,
        ListToArrayDestructRector::class,
        ClosureToArrowFunctionRector::class,
        IfToNullCoalescingAssignRector::class,
        RemoveUnusedVariableInCatchRector::class,
        StringableForToStringRector::class,
        ClassOnObjectRector::class,
        StrStartsWithRector::class,
        ChangeSwitchToMatchRector::class,
        PreferPHPUnitThisCallRector::class,
        DataProviderArrayItemsNewLinedRector::class,
        AssertEqualsToSameRector::class,
        DeclareStrictTypesTestsRector::class,
        FinalizeTestCaseClassRector::class,
        PrivatizeFinalClassMethodRector::class,
        PrivatizeFinalClassPropertyRector::class,
        AddArrowFunctionReturnTypeRector::class,
        AddMethodCallBasedStrictParamTypeRector::class,
        AddReturnDocblockForScalarArrayFromAssignsRector::class,
        AddClosureParamTypeForArrayMapRector::class,
        TypedPropertyFromAssignsRector::class,
        AddReturnDocblockForCommonObjectDenominatorRector::class,
        DocblockGetterReturnArrayFromPropertyDocblockVarRector::class,
        DocblockReturnArrayFromDirectArrayInstanceRector::class,
        MergePhpstanDocTagIntoNativeRector::class,
    ])
    ->withSkip([
        // compound assignment is not allowed on string offsets
        CombinedAssignRector::class => [
            __DIR__ . '/phpseclib/Crypt/EC/Curves/Curve448.php',
            __DIR__ . '/phpseclib/Crypt/EC/Curves/Ed25519.php',
            __DIR__ . '/phpseclib/Crypt/EC/Curves/Ed448.php',
            __DIR__ . '/phpseclib/Crypt/EC/Formats/Keys/Common.php',
            __DIR__ . '/phpseclib/Crypt/Hash.php',
            __DIR__ . '/phpseclib/File/ASN1.php',
            __DIR__ . '/phpseclib/Math/BinaryField.php',
        ],
        // the properties can be uninitialized or unset(), and PHPStan doesn't see validateSignature() set X509's $issuer
        IssetOnPropertyObjectToPropertyExistsRector::class => [
            __DIR__ . '/phpseclib/File/ASN1/Constructed.php',
            __DIR__ . '/phpseclib/File/CMS/SignedData.php',
            __DIR__ . '/phpseclib/File/X509.php',
            __DIR__ . '/phpseclib/Net/SFTP/Stream.php',
        ],
        // drops the commented out cases and the PHPStan ignore
        SingularSwitchToIfRector::class => [
            __DIR__ . '/phpseclib/Crypt/Common/Formats/Keys/PKCS8.php',
            __DIR__ . '/phpseclib/File/CMS/EncryptedData.php',
            __DIR__ . '/phpseclib/File/CMS/SignedData.php',
        ],
        // the ASN1 mapping values are mixed
        StrictArraySearchRector::class => [
            __DIR__ . '/phpseclib/File/ASN1.php',
            __DIR__ . '/phpseclib/File/ASN1/Constructed.php',
        ],
        // mixed quotes in eval() code
        SimplifyQuoteEscapeRector::class => [
            __DIR__ . '/phpseclib/Math/BigInteger/Engines/BCMath/Reductions/EvalBarrett.php',
        ],
        // the casts keep the types for PHPStan
        RecastingRemovalRector::class => [
            __DIR__ . '/phpseclib/Crypt/Common/SymmetricKey.php',
            __DIR__ . '/phpseclib/File/ASN1.php',
            __DIR__ . '/tests/Unit/File/X509/LogotypeTest.php',
        ],
        // @return static is more precise than the native type
        RemoveUselessReturnTagRector::class => [
            __DIR__ . '/phpseclib/Crypt/Common/PrivateKey.php',
            __DIR__ . '/phpseclib/Math/BigInteger/Engines/Engine.php',
            __DIR__ . '/phpseclib/Math/BigInteger/Engines/PHP.php',
        ],
        // drops the PHPStan ignore
        IfIssetToCoalescingRector::class => [
            __DIR__ . '/phpseclib/File/Common/Traits/Extension.php',
        ],
        // PHPStan reports a repeated assertSame() on the same call as unresolvable type
        AssertEqualsToSameRector::class => [
            __DIR__ . '/tests/Functional/Net/SSH2Test.php',
        ],
        // DH, DSA, EC, MLDSA and RSA set these properties on the keys they load
        PrivatizeFinalClassPropertyRector::class => [
            __DIR__ . '/phpseclib/Crypt/DH/PrivateKey.php',
            __DIR__ . '/phpseclib/Crypt/DSA/PrivateKey.php',
            __DIR__ . '/phpseclib/Crypt/EC/PrivateKey.php',
            __DIR__ . '/phpseclib/Crypt/MLDSA/PrivateKey.php',
            __DIR__ . '/phpseclib/Crypt/MLDSA/PublicKey.php',
            __DIR__ . '/phpseclib/Crypt/RSA/PrivateKey.php',
        ],
    ]);
