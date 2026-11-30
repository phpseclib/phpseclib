<?php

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
if (file_put_contents('tests/phpunit.xml', $config) === false) {
    throw new RuntimeException('file_put_contents() failed: tests/phpunit.xml');
}
unlink('tests/Functional/Net/SSH2Test.php');
unlink('tests/Unit/Net/SSH2UnitTest.php');