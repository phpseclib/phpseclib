<?php

/**
 * Pure-PHP implementation of SCP.
 *
 * PHP version 8.1+
 *
 * The API for this library is modeled after the API from PHP's {@link http://php.net/book.ftp FTP extension}.
 *
 * Here's a short example of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $scp = new \phpseclib4\Net\SCP('www.domain.tld');
 *    if (!$scp->login('username', 'password')) {
 *        exit('Login Failed');
 *    }
 *
 *    echo $scp->exec('pwd') . "\r\n";
 *    $scp->put('filename.ext', 'hello, world!');
 *    echo $scp->exec('ls -latr');
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2013-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

namespace phpseclib4\Net;

use phpseclib4\Common\Functions\Files;
use phpseclib4\Exception\{
    FileSystemException,
    InvalidArgumentException,
    InvalidStateException,
    SSHChannelExitSignalException,
    TimeoutException,
    UnexpectedSSHMessageException,
    UnexpectedValueException
};

use function basename;
use function chr;
use function fclose;
use function fopen;
use function fread;
use function fstat;
use function fwrite;
use function in_array;
use function is_bool;
use function is_file;
use function is_null;
use function is_resource;
use function preg_match;
use function rewind;
use function rtrim;
use function str_contains;
use function str_replace;
use function stream_copy_to_stream;
use function stream_get_meta_data;
use function strlen;
use function substr;

/**
 * Pure-PHP implementations of SCP.
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class SCP extends SSH2
{
    /**
     * Reads data from a local file.
     *
     * @see self::put()
     */
    public const SOURCE_LOCAL_FILE = 1;
    /**
     * Reads data from a string.
     *
     * @see self::put()
     */
    // this value isn't really used anymore but i'm keeping it reserved for historical reasons
    public const SOURCE_STRING = 2;
    /**
     * SCP.php doesn't support SOURCE_CALLBACK because, with that one, we don't know the size, in advance
     */
    //const SOURCE_CALLBACK = 16;

    /**
     * Uploads a file to the SCP server.
     *
     * By default, SCP::put() does not read from the local filesystem.  $data is dumped directly into $remote_file.
     * So, for example, if you set $data to 'filename.ext' and then do SCP::get(), you will get a file, twelve bytes
     * long, containing 'filename.ext' as its contents.
     *
     * Setting $mode to self::SOURCE_LOCAL_FILE will change the above behavior.  With self::SOURCE_LOCAL_FILE, $remote_file will
     * contain as many bytes as filename.ext does on your local filesystem.  If your filename.ext is 1MB then that is how
     * large $remote_file will be, as well.
     *
     * Currently, only binary mode is supported.  As such, if the line endings need to be adjusted, you will need to take
     * care of that, yourself.
     *
     * @param string|resource $data
     */
    public function put(
        string $remote_file,
        #[\SensitiveParameter] mixed $data,
        int $mode = self::SOURCE_STRING,
        ?\Closure $callback = null
    ): void {
        if (!$this->isAuthenticated()) {
            throw new InvalidStateException('Unable to upload file. Not connected.');
        }

        if (empty($remote_file)) {
            throw new InvalidArgumentException('Remote Filename cannot be blank');
        }

        // the file name goes into the "C" record, which a newline ends
        if (str_contains(basename($remote_file), "\n")) {
            throw new InvalidArgumentException('Remote Filename cannot contain a newline');
        }

        $this->initExec('scp -t ' . self::escapeRemotePath($remote_file)); // -t = to
        $this->get_scp_response();

        $packet_size = $this->packet_size_client_to_server[self::CHANNEL_EXEC] - 4;

        $remote_file = basename($remote_file);

        switch (true) {
            case is_resource($data):
                $mode &= ~self::SOURCE_LOCAL_FILE;
                $info = stream_get_meta_data($data);
                // @phpstan-ignore isset.offset (Valid socket stream metadata may omit wrapper_type; preserve safe handling of resource sources.)
                if (isset($info['wrapper_type']) && $info['wrapper_type'] === 'PHP' && $info['stream_type'] === 'Input') {
                    $fp = fopen('php://memory', 'w+');
                    stream_copy_to_stream($data, $fp);
                    rewind($fp);
                } else {
                    $fp = $data;
                }
                break;
            case $mode & self::SOURCE_LOCAL_FILE:
                if (!is_file($data)) {
                    throw new FileSystemException("$data is not a valid file");
                }
                try {
                    $fp = Files::open($data, 'rb');
                } catch (FileSystemException $e) {
                    $this->close_channel(self::CHANNEL_EXEC);
                    throw $e;
                }
        }

        if (isset($fp)) {
            $stat = fstat($fp);
            $size = !empty($stat) ? $stat['size'] : 0;
        } else {
            $size = strlen($data);
        }

        $size = $size < 0 ? ($size & 0x7FFFFFFF) + 0x80000000 : $size;

        $temp = 'C0644 ' . $size . ' ' . $remote_file . "\n";
        $this->send_channel_packet(self::CHANNEL_EXEC, $temp);
        $this->get_scp_response();

        $sent = 0;
        while ($sent < $size) {
            // @phpstan-ignore variable.undefined (Supported SCP modes select string data or a local file; other source flags are unsupported.)
            $temp = $mode & self::SOURCE_STRING ? substr($data, $sent, $packet_size) : fread($fp, $packet_size);
            $this->send_channel_packet(self::CHANNEL_EXEC, $temp);
            $sent += strlen($temp);

            if (isset($callback)) {
                $callback($sent);
            }
        }
        $this->close_channel(self::CHANNEL_EXEC);

        if ($mode !== self::SOURCE_STRING) {
            // @phpstan-ignore variable.undefined (Every supported non-string SCP source initializes $fp; other mode values are unsupported.)
            fclose($fp);
        }
    }

    /**
     * Downloads a file from the SCP server.
     *
     * Returns a string containing the contents of $remote_file if $local_file is left undefined.
     * If $local_file is defined, writes the file locally and returns null.
     *
     * @param string|resource|null $local_file
     */
    public function get(string $remote_file, mixed $local_file = null, ?\Closure $progressCallback = null): ?string
    {
        if (!$this->isAuthenticated()) {
            throw new InvalidStateException('Unable to download file. Not connected.');
        }

        $this->initExec('scp -f ' . self::escapeRemotePath($remote_file)); // -f = from

        $this->send_channel_packet(self::CHANNEL_EXEC, chr(0));
        $info = $this->get_scp_response();

        $this->send_channel_packet(self::CHANNEL_EXEC, chr(0));

        // a match always starts at the first character of a run of non-spaces, so (?<![^ ]) doesn't change what's matched;
        // it stops PCRE from trying every other character too, which takes quadratic time on PHP < 7.2 or without PCRE's JIT
        if (!preg_match('#(?<![^ ])(?<perms>[^ ]+) (?<size>\d+) (?<name>.+)#', rtrim($info), $info)) {
            $this->close_channel(self::CHANNEL_EXEC);
            throw new UnexpectedSSHMessageException('Response did not meet expected format');
        }

        $fclose_check = false;
        if (is_resource($local_file)) {
            $fp = $local_file;
            $content = null;
        } elseif (isset($local_file)) {
            try {
                $fp = Files::open($local_file, 'wb');
            } catch (FileSystemException $e) {
                $this->close_channel(self::CHANNEL_EXEC);
                throw $e;
            }
            $fclose_check = true;
            $content = null;
        } else {
            $content = '';
        }

        $size = 0;
        while (true) {
            try {
                $data = $this->get_scp_response(false);
            } catch (SSHChannelExitSignalException $e) {
                if (is_null($local_file)) {
                    $e->partialOutput = $content;
                }
                throw $e;
            }
            // SCP usually seems to split stuff out into 16k chunks
            $length = strlen($data);
            $size += $length;
            $end = $size > $info['size'];
            if ($end) {
                $diff = $size - $info['size'];
                $offset = (int) ($length - $diff);
                if ($data[$offset] === chr(0)) {
                    $data = substr($data, 0, -$diff);
                } else {
                    $type = $data[$offset] === chr(1) ? 'warning' : 'error';
                    $this->close_channel(self::CHANNEL_EXEC);
                    throw new FileSystemException("Received a $type from server: " . substr($data, 1));
                }
            }

            if (is_null($local_file)) {
                $content .= $data;
            } else {
                fwrite($fp, $data);
            }

            if (isset($progressCallback)) {
                $progressCallback($size);
            }

            if ($end) {
                break;
            }
        }

        $this->close_channel(self::CHANNEL_EXEC);

        if ($fclose_check) {
            fclose($fp);
        }

        // if $content isn't set that means a file was written to
        return $content;
    }

    /**
     * Quotes a path for the server's shell
     *
     * escapeshellarg() quotes for the shell of the system that PHP is running on, which isn't necessarily the shell
     * of the server. On Windows, escapeshellarg() uses double quotes, in which a POSIX shell still expands $(...) and
     * `...`, so the path is quoted for a POSIX shell, as escapeshellarg() does everywhere else.
     */
    private static function escapeRemotePath(string $path): string
    {
        return "'" . str_replace("'", "'\\''", $path) . "'";
    }

    private function get_scp_response(bool $check_for_null = true): string
    {
        $response = $this->get_channel_packet(self::CHANNEL_EXEC, true);
        if (is_bool($response)) {
            throw $this->is_timeout ?
                new TimeoutException('SCP get() timed out') :
                new UnexpectedValueException('Error reading additional SCP data');
        }
        // per https://goteleport.com/blog/scp-familiar-simple-insecure-slow/ non-zero responses mean there are errors
        if ($check_for_null && in_array($response[0], ["\1", "\2"], true)) {
            $type = $response[0] === chr(1) ? 'warning' : 'error';
            $this->close_channel(self::CHANNEL_EXEC);
            throw new FileSystemException("Received a $type from server: " . substr($response, 1));
        }
        return $response;
    }
}
