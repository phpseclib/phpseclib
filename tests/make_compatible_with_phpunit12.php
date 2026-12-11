<?php

/**
 * Returns the attribute that replaces a @group, @dataProvider, @depends or @requires tag
 */
function metadataAttribute($tag, $value)
{
    switch ($tag) {
        case 'group':
            return "Group('$value')";
        case 'dataProvider':
            return "DataProvider('$value')";
        case 'depends':
            return "Depends('$value')";
    }
    if (preg_match('~^(PHP|PHPUnit) +([<>=!]*) *(\S+)$~', $value, $matches)) {
        $attribute = $matches[1] === 'PHP' ? 'RequiresPhp' : 'RequiresPhpunit';
        $operator = $matches[2] === '' ? '>=' : $matches[2];
        // PHPUnit 12 warns about versions like 7.0 that leave out a part
        $version = $matches[3] . str_repeat('.0', max(0, 2 - substr_count($matches[3], '.')));
        return "$attribute('$operator $version')";
    }
    throw new RuntimeException("@$tag $value has no attribute here yet");
}

/** @var iterable<SplFileInfo> $files */
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(__DIR__));
foreach ($files as $file) {
    if ($file->getExtension() === 'php' && $file->getPathname() !== __FILE__) {
        $fileContents = file_get_contents($file->getPathname());
        if ($fileContents === false) {
            throw new RuntimeException('file_get_contents() failed: ' . $file->getPathname());
        }
        $patternToReplacementMap = [
            '~ /\*\* @dataProvider ([a-zA-Z0-9]+) \*/~' => ' #[\PHPUnit\Framework\Attributes\DataProvider("$1")]',
            '~ /\*\* @depends ([a-zA-Z0-9m]+) \*/~' => ' #[\PHPUnit\Framework\Attributes\Depends("$1")]',
            //'~ ->setMethods\(\[~' => ' ->onlyMethods([',
        ];
        $updatedFileContents = preg_replace(
            array_keys($patternToReplacementMap),
            array_values($patternToReplacementMap),
            $fileContents
        );
        // PHPUnit 11 deprecates metadata in doc-comments and PHPUnit 12 ignores it, so it's added as attributes.
        // Windows checks the tests out with CRLF line endings
        $updatedFileContents = preg_replace_callback(
            '~^([ \t]*)/\*\*((?:(?!\*/).)*)\*/(\r?\n)(?:[ \t]*#\[[^\r\n]*\r?\n)*(?=[ \t]*(?:(?:abstract|final|public|protected|private|static) +)*(?:function|class) )~ms',
            function ($matches) {
                preg_match_all('~@(group|dataProvider|depends|requires) +(.*?)\s*$~m', $matches[2], $tags, PREG_SET_ORDER);
                $attributes = '';
                foreach ($tags as $tag) {
                    $attributes .= $matches[1] . '#[\PHPUnit\Framework\Attributes\\' . metadataAttribute($tag[1], $tag[2]) . ']' . $matches[3];
                }
                return $matches[0] . $attributes;
            },
            $updatedFileContents
        );
        if (file_put_contents($file->getPathname(), $updatedFileContents) === false) {
            throw new RuntimeException('file_put_contents() failed: ' . $file->getPathname());
        }
    }
}
// PHPUnit 10 moved the code coverage filter from <coverage> to <source>
$config = file_get_contents('tests/phpunit.xml');
if ($config === false) {
    throw new RuntimeException('file_get_contents() failed: tests/phpunit.xml');
}
$config = str_replace(['<coverage>', '</coverage>'], ['<source>', '</source>'], $config);
// PHPUnit 10 reports deprecations, notices and warnings instead of turning them into exceptions, and has no
// convertDeprecationsToExceptions, so it fails on them with these instead
require 'vendor/autoload.php';
$failOn = [
    'failOnDeprecation',
    'failOnNotice',
    'failOnPhpunitDeprecation',
    'failOnPhpunitWarning',
];
if (version_compare(PHPUnit\Runner\Version::id(), '11', '<')) {
    // The ParaTest versions for PHPUnit 10 ignore displayDetailsOnAllIssues
    array_push(
        $failOn,
        'displayDetailsOnPhpunitDeprecations',
        'displayDetailsOnTestsThatTriggerDeprecations',
        'displayDetailsOnTestsThatTriggerErrors',
        'displayDetailsOnTestsThatTriggerNotices',
        'displayDetailsOnTestsThatTriggerWarnings'
    );
} else {
    $failOn[] = 'displayDetailsOnAllIssues';
}
if (version_compare(PHPUnit\Runner\Version::id(), '12', '>=')) {
    $failOn[] = 'failOnPhpunitNotice';
}
$config = str_replace('convertDeprecationsToExceptions="true"', implode("=\"true\"\n    ", $failOn) . '="true"', $config);
if (file_put_contents('tests/phpunit.xml', $config) === false) {
    throw new RuntimeException('file_put_contents() failed: tests/phpunit.xml');
}
unlink('tests/Functional/Net/SSH2Test.php');
unlink('tests/Unit/Net/SSH2UnitTest.php');