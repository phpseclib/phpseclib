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
        \Rector\CodeQuality\Rector\If_\ExplicitNullableObjectInstanceRector::class,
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
    ]);
