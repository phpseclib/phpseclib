<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2014-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Functional\Net;

use PHPUnit\Framework\Attributes\Depends;
use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Exception\FileSystemException;
use phpseclib4\Net\SCP;
use phpseclib4\Tests\PhpseclibFunctionalTestCase;

use function bin2hex;
use function fclose;
use function file_get_contents;
use function filesize;
use function fopen;
use function is_resource;
use function random_bytes;
use function rewind;
use function str_repeat;
use function stream_get_contents;
use function strlen;

final class SCPSSH2UserStoryTest extends PhpseclibFunctionalTestCase
{
    private static string $remoteFile;
    private static string $exampleData;
    private static int $exampleDataLength;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        self::$remoteFile = 'phpseclib-scp-ssh2-' . bin2hex(random_bytes(8)) . '.txt';
        self::$exampleData = str_repeat('abscp12345', 1000);
        self::$exampleDataLength = 10000;
    }

    public function testConstructor(): SCP
    {
        $scp = new SCP($this->getEnv('SSH_HOSTNAME'));
        $this->assertTrue(
            $scp->login(
                $this->getEnv('SSH_USERNAME'),
                $this->getEnv('SSH_PASSWORD')
            )
        );
        return $scp;
    }

    #[Depends('testConstructor')]
    public function testPutGetString(SCP $scp): SCP
    {
        $scp->put(self::$remoteFile, self::$exampleData);
        $content = $scp->get(self::$remoteFile);
        $this->assertSame(
            strlen($content),
            self::$exampleDataLength,
            'Failed asserting that string length matches expected length.'
        );
        $this->assertSame(
            $content,
            self::$exampleData,
            'Failed asserting that string content matches expected content.'
        );
        return $scp;
    }

    #[Depends('testPutGetString')]
    public function testGetFile(SCP $scp): SCP
    {
        $localFilename = $this->createTempFile();
        $scp->get(self::$remoteFile, $localFilename);
        $this->assertContains(
            filesize($localFilename),
            [self::$exampleDataLength, self::$exampleDataLength + 1],
            'Failed asserting that filesize matches expected data size.'
        );
        $this->assertContains(
            file_get_contents($localFilename),
            [self::$exampleData, self::$exampleData . "\0"],
            'Failed asserting that file content matches expected content.'
        );
        return $scp;
    }

    #[Depends('testGetFile')]
    public function testGetResource(SCP $scp): SCP
    {
        $fp = fopen('php://temp', 'w+');
        $this->assertNull($scp->get(self::$remoteFile, $fp));
        $this->assertTrue(is_resource($fp));
        rewind($fp);
        $this->assertSame(self::$exampleData, stream_get_contents($fp));
        fclose($fp);

        return $scp;
    }

    #[Depends('testGetResource')]
    #[Group('github873')]
    public function testGetBadFilePutGet(SCP $scp): SCP
    {
        $scp->exec('rm ' . self::$remoteFile);
        try {
            $scp->get(self::$remoteFile);
            self::fail('Failed asserting that get() on a non-existent file failed');
        } catch (FileSystemException) {
        }
        $scp->put(self::$remoteFile, self::$exampleData);
        $content = $scp->get(self::$remoteFile);
        $this->assertSame(
            $content,
            self::$exampleData,
            'Failed asserting that string content matches expected content.'
        );
        return $scp;
    }
}
