<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2014-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Functional\Net;

use phpseclib4\Exception\FileSystemException;
use phpseclib4\Net\SFTP;
use phpseclib4\Net\SFTP\FileType;
use phpseclib4\Net\SFTP\StatusCode;
use phpseclib4\Tests\PhpseclibFunctionalTestCase;

final class SFTPUserStoryTest extends PhpseclibFunctionalTestCase
{
    protected static string $scratchDir;
    protected static string $exampleData;
    protected static int $exampleDataLength;
    protected static string $buffer;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        self::$scratchDir = uniqid('phpseclib-sftp-scratch-');

        self::$exampleData = str_repeat('abcde12345', 1000);
        self::$exampleDataLength = 10000;
    }

    public function testConstructor(): SFTP
    {
        $sftp = new SFTP($this->getEnv('SSH_HOSTNAME'));

        // @phpstan-ignore method.alreadyNarrowedType (Preserve the SFTP constructor test assertion.)
        $this->assertIsObject(
            $sftp,
            'Could not construct NET_SFTP object.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testConstructor')]
    public function testPasswordLogin(SFTP $sftp): SFTP
    {
        $username = $this->getEnv('SSH_USERNAME');
        $password = $this->getEnv('SSH_PASSWORD');
        $this->assertTrue(
            $sftp->login($username, $password),
            'SSH2/SFTP login using password failed.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testPasswordLogin')]
    public function testPwdHome(SFTP $sftp): SFTP
    {
        $this->assertSame(
            $this->getEnv('SSH_HOME'),
            $sftp->pwd(),
            'Failed asserting that pwd() returns home directory after login.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testPwdHome')]
    public function testMkDirScratch(SFTP $sftp): SFTP
    {
        $dirname = self::$scratchDir;

        $sftp->mkdir($dirname);
        $sftp->mkdir($dirname);
        $this->assertTrue(
            $sftp->is_dir($dirname),
            "Failed asserting that repeated mkdir leaves the existing directory $dirname intact."
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testMkDirScratch')]
    public function testChDirScratch(SFTP $sftp): SFTP
    {
        $sftp->chdir(self::$scratchDir);

        $pwd = $sftp->pwd();

        $this->assertStringStartsWith(
            $this->getEnv('SSH_HOME'),
            $pwd,
            'Failed asserting that the home directory is a prefix of the ' .
            'current working directory.'
        );

        $this->assertStringEndsWith(
            self::$scratchDir,
            $pwd,
            'Failed asserting that the scratch directory name is a suffix ' .
            'of the current working directory.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChDirScratch')]
    public function testStatOnDir(SFTP $sftp): SFTP
    {
        $this->assertSame(
            FileType::DIRECTORY,
            $sftp->stat('.')['type'],
            'Failed asserting that the cwd is a directory.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testStatOnDir')]
    public function testPutSizeGetFile(SFTP $sftp): SFTP
    {
        $sftp->put('file1.txt', self::$exampleData);

        $this->assertSame(
            self::$exampleDataLength,
            $sftp->filesize('file1.txt'),
            'Failed asserting that put example data has the expected length'
        );

        $this->assertSame(
            self::$exampleData,
            $sftp->get('file1.txt'),
            'Failed asserting that get() returns expected example data.'
        );

        $sftp->put('file1.txt', 'xxx', SFTP::RESUME);

        $this->assertSame(
            self::$exampleDataLength + 3,
            $sftp->filesize('file1.txt'),
            'Failed asserting that put example data has the expected length'
        );

        $this->assertSame(
            self::$exampleData . 'xxx',
            $sftp->get('file1.txt'),
            'Failed asserting that get() returns expected example data.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testPutSizeGetFile')]
    public function testPutSizeGetFileCallback(SFTP $sftp): SFTP
    {
        self::$buffer = self::$exampleData;
        $closure = function (int $length): ?string {
            $r = substr(self::$buffer, 0, $length);
            self::$buffer = substr(self::$buffer, $length);
            if (strlen($r)) {
                return $r;
            }
            return null;
        };
        $sftp->put('file1.txt', $closure, $sftp::SOURCE_CALLBACK);

        $this->assertSame(
            self::$exampleDataLength,
            $sftp->filesize('file1.txt'),
            'Failed asserting that put example data has the expected length'
        );

        $this->assertSame(
            self::$exampleData,
            $sftp->get('file1.txt'),
            'Failed asserting that get() returns expected example data.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testPutSizeGetFileCallback')]
    public function testTouch(SFTP $sftp): SFTP
    {
        $sftp->touch('file2.txt');

        $this->assertTrue(
            $sftp->file_exists('file2.txt'),
            "Failed asserting that touch()'d file exists"
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testTouch')]
    public function testTouchExistingFile(SFTP $sftp): SFTP
    {
        $sftp->touch('file2.txt', 1000000000);

        $this->assertSame(
            1000000000,
            $sftp->filemtime('file2.txt'),
            'Failed asserting that touch() set the modification time of an existing file'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testTouchExistingFile')]
    public function testTruncate(SFTP $sftp): SFTP
    {
        $sftp->touch('file3.txt');

        $sftp->truncate('file3.txt', 1024 * 1024);

        $this->assertSame(
            1024 * 1024,
            $sftp->filesize('file3.txt'),
            "Failed asserting that truncate()'d file has the expected length"
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testTruncate')]
    #[\PHPUnit\Framework\Attributes\Group('github850')]
    public function testChModOnFile(SFTP $sftp): SFTP
    {
        $sftp->chmod('file1.txt', 0o755);
        $this->assertSame(0o755, $sftp->stat('file1.txt')['mode'] & 0o777);

        return $sftp;
    }

    public function testRecursiveChmod(): void
    {
        $sftp = new SFTP($this->getEnv('SSH_HOSTNAME'));
        $this->assertTrue($sftp->login(
            $this->getEnv('SSH_USERNAME'),
            $this->getEnv('SSH_PASSWORD')
        ));

        $root = 'recursive-chmod-' . bin2hex(random_bytes(5));
        $sftp->mkdir($root, 0700);
        try {
            $sftp->mkdir("$root/empty", 0700);
            $sftp->mkdir("$root/one", 0700);
            $sftp->mkdir("$root/many", 0700);
            $sftp->mkdir("$root/nested/inner", 0700, true);
            $sftp->put("$root/one/only.txt", 'one');
            $sftp->put("$root/many/a.txt", 'a');
            $sftp->put("$root/many/b.txt", 'b');
            $sftp->put("$root/nested/inner/leaf.txt", 'leaf');

            $this->assertEqualsCanonicalizing(['.', '..'], $sftp->nlist("$root/empty"));
            $sftp->chmod($root, 0711, true);
            $sftp->clearStatCache();

            foreach (
                [
                    $root,
                    "$root/empty",
                    "$root/one",
                    "$root/one/only.txt",
                    "$root/many",
                    "$root/many/a.txt",
                    "$root/many/b.txt",
                    "$root/nested",
                    "$root/nested/inner",
                    "$root/nested/inner/leaf.txt",
                ] as $path
            ) {
                $this->assertSame(0711, $sftp->stat($path)['mode'] & 0777, $path);
            }
        } finally {
            if ($sftp->file_exists($root)) {
                $sftp->delete($root, true);
            }
        }
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChModOnFile')]
    public function testChDirOnFile(SFTP $sftp): SFTP
    {
        $pwd = $sftp->pwd();
        try {
            $sftp->chdir('file1.txt');
            self::fail('Failed to assert that the cwd cannot be changed to a file');
        } catch (FileSystemException) {
        }
        $this->assertSame($pwd, $sftp->pwd());

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChDirOnFile')]
    public function testFileExistsIsFileIsDirFile(SFTP $sftp): SFTP
    {
        $this->assertTrue(
            $sftp->file_exists('file1.txt'),
            'Failed asserting that file_exists() on example file returns true.'
        );

        $this->assertTrue(
            $sftp->is_file('file1.txt'),
            'Failed asserting that is_file() on example file returns true.'
        );

        $this->assertFalse(
            $sftp->is_dir('file1.txt'),
            'Failed asserting that is_dir() on example file returns false.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testFileExistsIsFileIsDirFile')]
    public function testFileExistsIsFileIsDirFileNonexistent(SFTP $sftp): SFTP
    {
        $this->assertFalse(
            $sftp->file_exists('file4.txt'),
            'Failed asserting that a nonexistent file does not exist.'
        );

        $this->assertFalse(
            $sftp->is_file('file4.txt'),
            'Failed asserting that is_file() on nonexistent file returns false.'
        );

        $this->assertFalse(
            $sftp->is_dir('file4.txt'),
            'Failed asserting that is_dir() on nonexistent file returns false.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testFileExistsIsFileIsDirFileNonexistent')]
    public function testSortOrder(SFTP $sftp): SFTP
    {
        $sftp->mkdir('temp');

        $sftp->setListOrder('filename', SORT_DESC);

        $list = $sftp->nlist();
        $expected = ['.', '..', 'temp', 'file3.txt', 'file2.txt', 'file1.txt'];

        $this->assertSame(
            $list,
            $expected,
            'Failed asserting that list sorted correctly.'
        );

        $sftp->setListOrder('filename', SORT_ASC);

        $list = $sftp->nlist();
        $expected = ['.', '..', 'temp', 'file1.txt', 'file2.txt', 'file3.txt'];

        $this->assertSame(
            $list,
            $expected,
            'Failed asserting that list sorted correctly.'
        );

        $sftp->setListOrder('size', SORT_DESC);

        $files = $sftp->nlist();

        $last_size = 0x7FFFFFFF;
        foreach ($files as $file) {
            if ($sftp->is_file($file)) {
                $cur_size = $sftp->filesize($file);
                $this->assertLessThanOrEqual(
                    $last_size,
                    $cur_size,
                    'Failed asserting that nlist() is in descending order'
                );
                $last_size = $cur_size;
            }
        }

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testSortOrder')]
    public function testResourceXfer(SFTP $sftp): SFTP
    {
        $fp = fopen('res.txt', 'w+');
        // @phpstan-ignore method.alreadyNarrowedType (Keep checking what get() returns at runtime.)
        $this->assertNull($sftp->get('file1.txt', $fp));
        rewind($fp);
        $sftp->put('file4.txt', $fp);
        fclose($fp);

        $this->assertSame(
            self::$exampleData,
            $sftp->get('file4.txt'),
            'Failed asserting that a file downloaded into a resource and reuploaded from a resource has the correct data'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testResourceXfer')]
    public function testSymlink(SFTP $sftp): SFTP
    {
        $sftp->symlink('file3.txt', 'symlink');
        $this->assertSame('file3.txt', $sftp->readlink('symlink'));

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testSymlink')]
    public function testStatLstatCache(SFTP $sftp): SFTP
    {
        $stat = $sftp->stat('symlink');
        $lstat = $sftp->lstat('symlink');
        $this->assertNotEquals(
            $stat,
            $lstat,
            'Failed asserting that stat and lstat returned different output for a symlink'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testStatLstatCache')]
    public function testLinkFile(SFTP $sftp): SFTP
    {
        $this->assertTrue(
            $sftp->is_link('symlink'),
            'Failed asserting that symlink is a link'
        );
        $this->assertTrue(
            $sftp->is_file('symlink'),
            'Failed asserting that symlink is a file'
        );
        $this->assertFalse(
            $sftp->is_dir('symlink'),
            'Failed asserting that symlink is not a directory'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testLinkFile')]
    public function testReadlink(SFTP $sftp): SFTP
    {
        // @phpstan-ignore method.alreadyNarrowedType (Preserve the readlink return-type test assertion.)
        $this->assertIsString(
            $sftp->readlink('symlink'),
            "Failed asserting that a symlink's target could be read"
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testReadlink')]
    #[\PHPUnit\Framework\Attributes\Group('github716')]
    public function testStatOnCWD(SFTP $sftp): SFTP
    {
        $stat = $sftp->stat('.');
        // @phpstan-ignore method.alreadyNarrowedType (Preserve the stat return-type test assertion.)
        $this->assertIsArray(
            $stat,
            'Failed asserting that stat on . returns an array'
        );
        $lstat = $sftp->lstat('.');
        // @phpstan-ignore method.alreadyNarrowedType (Preserve the lstat return-type test assertion.)
        $this->assertIsArray(
            $lstat,
            'Failed asserting that lstat on . returns an array'
        );

        return $sftp;
    }

    /**
     * on older versions this would result in a fatal error
     */
    #[\PHPUnit\Framework\Attributes\Depends('testStatOnCWD')]
    #[\PHPUnit\Framework\Attributes\Group('github402')]
    public function testStatcacheFix(SFTP $sftp): SFTP
    {
        // Name used for both directory and file.
        $name = 'stattestdir';
        $sftp->mkdir($name);
        $this->assertTrue($sftp->is_dir($name));
        $sftp->chdir($name);
        $this->assertStringEndsWith(self::$scratchDir . '/' . $name, $sftp->pwd());
        $this->assertFalse($sftp->file_exists($name));
        $sftp->touch($name);
        $this->assertTrue($sftp->is_file($name));
        $sftp->chdir('..');
        $this->assertStringEndsWith(self::$scratchDir, $sftp->pwd());
        $this->assertTrue($sftp->is_dir($name));
        $this->assertTrue($sftp->is_file("$name/$name"));
        $sftp->delete($name, true);

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testStatcacheFix')]
    public function testChDirUpHome(SFTP $sftp): SFTP
    {
        $sftp->chdir('../');

        $this->assertSame(
            $this->getEnv('SSH_HOME'),
            $sftp->pwd(),
            'Failed asserting that pwd() returns home directory.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChDirUpHome')]
    public function testFileExistsIsFileIsDirDir(SFTP $sftp): SFTP
    {
        $this->assertTrue(
            $sftp->file_exists(self::$scratchDir),
            'Failed asserting that file_exists() on scratch dir returns true.'
        );

        $this->assertFalse(
            $sftp->is_file(self::$scratchDir),
            'Failed asserting that is_file() on example file returns false.'
        );

        $this->assertTrue(
            $sftp->is_dir(self::$scratchDir),
            'Failed asserting that is_dir() on example file returns true.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testFileExistsIsFileIsDirDir')]
    public function testTruncateLargeFile(SFTP $sftp): SFTP
    {
        $filesize = (4 * 1024 + 16) * 1024 * 1024;
        $filename = 'file-large-from-truncate-4112MiB.txt';
        $sftp->touch($filename);
        $sftp->truncate($filename, $filesize);
        $this->assertSame($filesize, $sftp->filesize($filename));

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testTruncateLargeFile')]
    public function testRmDirScratch(SFTP $sftp): SFTP
    {
        try {
            $sftp->rmdir(self::$scratchDir);
        } catch (FileSystemException $e) {
            // directory isn't empty
            $this->assertSame(StatusCode::FAILURE, $e->getCode());
        }

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testRmDirScratch')]
    public function testDeleteRecursiveScratch(SFTP $sftp): SFTP
    {
        $sftp->delete(self::$scratchDir);
        $list = $sftp->nlist();
        $this->assertNotContains(self::$scratchDir, $list);

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testDeleteRecursiveScratch')]
    public function testRmDirScratchNonexistent(SFTP $sftp): SFTP
    {
        try {
            $sftp->rmdir(self::$scratchDir);
        } catch (FileSystemException $e) {
            // directory doesn't exist
            $this->assertSame(StatusCode::NO_SUCH_FILE, $e->getCode());
        }

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testRmDirScratchNonexistent')]
    #[\PHPUnit\Framework\Attributes\Group('github706')]
    public function testDeleteEmptyDir(SFTP $sftp): SFTP
    {
        $sftp->mkdir(self::$scratchDir);
        // @phpstan-ignore method.alreadyNarrowedType (Preserve the directory-stat test assertion.)
        $this->assertIsArray(
            $sftp->stat(self::$scratchDir),
            'Failed asserting that stat on an existent empty directory returns an array'
        );
        $sftp->delete(self::$scratchDir);
        try {
            $sftp->stat(self::$scratchDir);
            self::fail('Failed asserting that stat on a deleted directory returns false');
        } catch (FileSystemException) {
        }

        $sftp->delete(self::$scratchDir);
        $this->assertFalse(
            $sftp->file_exists(self::$scratchDir),
            'Failed asserting that recursive delete leaves a nonexistent directory absent.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testDeleteEmptyDir')]
    #[\PHPUnit\Framework\Attributes\Group('github735')]
    public function testStatVsLstat(SFTP $sftp): SFTP
    {
        $sftp->mkdir(self::$scratchDir);
        $sftp->chdir(self::$scratchDir);
        $sftp->put('text.txt', 'zzzzz');
        $sftp->symlink('text.txt', 'link.txt');
        $sftp->mkdir('subdir');
        $sftp->symlink('subdir', 'linkdir');

        $sftp->clearStatCache();

        // pre-populate the stat cache
        $sftp->nlist();

        $stat = $sftp->stat('link.txt');
        $this->assertSame(FileType::REGULAR, $stat['type']);
        $stat = $sftp->lstat('link.txt');
        $this->assertSame(FileType::SYMLINK, $stat['type']);

        $stat = $sftp->stat('linkdir');
        $this->assertSame(FileType::DIRECTORY, $stat['type']);
        $stat = $sftp->lstat('link.txt');
        $this->assertSame(FileType::SYMLINK, $stat['type']);

        $sftp->disableStatCache();

        $sftp->nlist();

        $stat = $sftp->stat('link.txt');
        $this->assertSame(FileType::REGULAR, $stat['type']);
        $stat = $sftp->lstat('link.txt');
        $this->assertSame(FileType::SYMLINK, $stat['type']);

        $stat = $sftp->stat('linkdir');
        $this->assertSame(FileType::DIRECTORY, $stat['type']);
        $stat = $sftp->lstat('link.txt');
        $this->assertSame(FileType::SYMLINK, $stat['type']);

        $sftp->enableStatCache();

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testStatVsLstat')]
    #[\PHPUnit\Framework\Attributes\Group('github830')]
    public function testUploadOffsets(SFTP $sftp): SFTP
    {
        $sftp->put('offset.txt', 'res.txt', SFTP::SOURCE_LOCAL_FILE, 0, 10);
        $this->assertSame(
            substr(self::$exampleData, 10),
            $sftp->get('offset.txt'),
            'Failed asserting that portions of a file could be uploaded.'
        );

        $sftp->put('offset.txt', 'res.txt', SFTP::SOURCE_LOCAL_FILE, self::$exampleDataLength - 100);
        $this->assertSame(
            substr(self::$exampleData, 10, -90) . self::$exampleData,
            $sftp->get('offset.txt'),
            'Failed asserting that you could upload into the middle of a file.'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testUploadOffsets')]
    public function testReadableWritable(SFTP $sftp): SFTP
    {
        $sftp->chmod('offset.txt', 0);
        $this->assertFalse($sftp->is_writable('offset.txt'));
        $this->assertFalse($sftp->is_writeable('offset.txt'));
        $this->assertFalse($sftp->is_readable('offset.txt'));

        $sftp->chmod('offset.txt', 0o777);
        $this->assertTrue($sftp->is_writable('offset.txt'));
        $this->assertTrue($sftp->is_writeable('offset.txt'));
        $this->assertTrue($sftp->is_readable('offset.txt'));

        $this->assertFalse($sftp->is_writable('nonexistantfile.ext'));
        $this->assertFalse($sftp->is_writeable('nonexistantfile.ext'));
        $this->assertFalse($sftp->is_readable('nonexistantfile.ext'));

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testReadableWritable')]
    #[\PHPUnit\Framework\Attributes\Group('github999')]
    public function testExecNlist(SFTP $sftp): SFTP
    {
        $sftp->enablePTY();
        $sftp->exec('ping google.com -c 5');
        sleep(5);
        $this->assertContains('offset.txt', $sftp->nlist());

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testExecNlist')]
    public function testRawlistDisabledStatCache(SFTP $sftp): SFTP
    {
        $sftp->mkdir(self::$scratchDir);
        $sftp->chdir(self::$scratchDir);
        $sftp->put('text.txt', 'zzzzz');
        $sftp->mkdir('subdir');
        $sftp->chdir('subdir');
        $sftp->put('leaf.txt', 'yyyyy');
        $sftp->chdir('../../');

        $list_cache_enabled = $sftp->rawlist('.', true);

        $sftp->clearStatCache();

        $sftp->disableStatCache();

        $list_cache_disabled = $sftp->rawlist('.', true);

        // '..' is the home directory, which the other test processes use too, so its times can change between the two listings
        unset($list_cache_enabled['..'], $list_cache_disabled['..']);

        // reading a directory can update its access time, so the two listings can disagree on those
        $this->assertEquals(
            $this->withoutAccessTimes($list_cache_enabled),
            $this->withoutAccessTimes($list_cache_disabled),
            'The files should be the same regardless of stat cache'
        );

        return $sftp;
    }

    /**
     * @param array<array-key, array<mixed>|\stdClass> $list a recursive rawlist()
     * @return array<array-key, array<mixed>|\stdClass>
     */
    private function withoutAccessTimes(array $list): array
    {
        foreach ($list as $name => $value) {
            if (is_array($value)) {
                $list[$name] = $this->withoutAccessTimes($value);
            } else {
                unset($value->atime);
            }
        }

        return $list;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testRawlistDisabledStatCache')]
    public function testNlistRecursiveDisabledStatCache(SFTP $sftp): SFTP
    {
        $sftp->enableStatCache();

        $list_cache_enabled = $sftp->nlist(self::$scratchDir, true);

        $sftp->clearStatCache();

        $sftp->disableStatCache();

        $list_cache_disabled = $sftp->nlist(self::$scratchDir, true);

        $this->assertContains(
            'subdir/leaf.txt',
            $list_cache_disabled,
            'Failed asserting that recursive nlist() descends into subdirectories with the stat cache disabled'
        );
        $this->assertEquals(
            $list_cache_enabled,
            $list_cache_disabled,
            'The files should be the same regardless of stat cache'
        );

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testRawlistDisabledStatCache')]
    public function testRawlistCallback(SFTP $sftp): SFTP
    {
        $files = [];
        $callback = function (string $dir, string $filename, array $attributes) use (&$files): void {
            $files[] = $filename;
        };

        $sftp->rawlist(self::$scratchDir, true, $callback);

        $this->assertContains('text.txt', $files);
        $this->assertContains('subdir', $files);
        $this->assertContains('leaf.txt', $files);

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testRawlistCallback')]
    public function testChownChgrp(SFTP $sftp): SFTP
    {
        $stat = $sftp->stat(self::$scratchDir);
        $sftp->chown(self::$scratchDir, $stat['uid']);
        $sftp->chgrp(self::$scratchDir, $stat['gid']);

        $sftp->clearStatCache();
        $stat2 = $sftp->stat(self::$scratchDir);
        $this->assertSame($stat['uid'], $stat2['uid']);
        $this->assertSame($stat['gid'], $stat2['gid']);

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChownChgrp')]
    #[\PHPUnit\Framework\Attributes\Group('github1934')]
    public function testCallableGetWithLength(SFTP $sftp): SFTP
    {
        $sftp->put('test.txt', 'zzzzz');
        // @phpstan-ignore method.alreadyNarrowedType (Keep checking what get() returns at runtime.)
        $this->assertNull($sftp->get('test.txt', function (string $data): void {
            $this->assertSame('z', $data);
        }, 0, 1));
        return $sftp;
    }


    #[\PHPUnit\Framework\Attributes\Depends('testChownChgrp')]
    public function testStatVfs(SFTP $sftp): void
    {
        $sftp->put('test.txt', 'aaaaa');
        $stat = $sftp->statvfs('test.txt');

        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('bsize', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('frsize', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('blocks', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('bfree', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('bavail', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('files', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('ffree', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('favail', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('fsid', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('flag', $stat);
        // @phpstan-ignore method.alreadyNarrowedType (Verify the actual server response fields.)
        $this->assertArrayHasKey('namemax', $stat);

        $this->assertSame(255, $stat['namemax']);
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChownChgrp')]
    public function testPosixRename(SFTP $sftp): void
    {
        $sftp->put('test1.txt', 'aaaaa');
        $sftp->put('test2.txt', 'bbbbb');

        $sftp->posix_rename('test1.txt', 'test2.txt');
        $this->assertSame('aaaaa', $sftp->get('test2.txt'));
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChownChgrp')]
    public function testMkdirChmod(SFTP $sftp): void
    {
        $sftp->mkdir('permtest', 0777);
        $this->assertSame(0777, $sftp->fileperms('permtest') & 0777);
        $sftp->rmdir('permtest');
        $sftp->mkdir('permtest', 0755);
        $this->assertSame(0755, $sftp->fileperms('permtest') & 0777);
        $sftp->rmdir('permtest');
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChownChgrp')]
    public function testHardlink(SFTP $sftp): void
    {
        $sftp->put('test3.txt', 'abcdefg');

        $sftp->hardlink('test3.txt', 'hardlink');
        $this->assertSame(
            'abcdefg',
            $sftp->get('hardlink'),
            'Failed asserting that a hardlink is the same as the original file'
        );
        $this->assertSame(
            $sftp->stat('test3.txt'),
            $sftp->stat('hardlink'),
            'Failed asserting that hardlink stat is the same as original file stat'
        );
    }

    #[\PHPUnit\Framework\Attributes\Depends('testChownChgrp')]
    public function testGetLocalFileThatIsAFunctionName(SFTP $sftp): SFTP
    {
        $sftp->put('test.txt', 'zzzzz');

        // print_r is a function name but here it's a file name and should be treated as such
        $cwd = getcwd();
        $this->assertIsString($cwd);
        chdir(sys_get_temp_dir());
        ob_start();
        $result = $sftp->get('test.txt', 'print_r');
        $output = ob_get_clean();
        $contents = file_exists('print_r') ? file_get_contents('print_r') : false;
        if ($contents !== false) {
            unlink('print_r');
        }
        chdir($cwd);

        // @phpstan-ignore method.alreadyNarrowedType (Keep checking what get() returns at runtime.)
        $this->assertNull($result);
        $this->assertSame('', $output);
        $this->assertSame('zzzzz', $contents);

        return $sftp;
    }

    #[\PHPUnit\Framework\Attributes\Group('github1959')]
    public function testReplyAfterTimeout(): void
    {
        // a connection of its own, since testExecNlist leaves a PTY exec open, which makes exec() fail
        $sftp = new SFTP($this->getEnv('SSH_HOSTNAME'));
        $this->assertTrue($sftp->login($this->getEnv('SSH_USERNAME'), $this->getEnv('SSH_PASSWORD')));

        $sftp->disableStatCache();
        $sftp->put('timeout.txt', 'aa');
        $fifo = $sftp->pwd() . '/timeout.fifo';
        $sftp->exec('mkfifo ' . escapeshellarg($fifo));

        // the server doesn't reply to opening a fifo until something opens it for writing too
        $sftp->setTimeout(1);
        try {
            $sftp->get($fifo);
        } catch (\RuntimeException) {
        }
        $this->assertTrue($sftp->isTimeout());

        $sftp->setTimeout(10);
        $sftp->exec('echo > ' . escapeshellarg($fifo));
        $this->assertSame(
            2,
            $sftp->filesize('timeout.txt'),
            'Failed asserting that a reply that arrived after a timeout was not taken as the next reply'
        );

        $sftp->delete($fifo);
    }
}
