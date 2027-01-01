<?php

/**
 * Pure-PHP implementation of SFTP.
 *
 * PHP version 8.1+
 *
 * Supports SFTPv2/3/4/5/6. Defaults to v3.
 *
 * The API for this library is modeled after the API from PHP's {@link http://php.net/book.ftp FTP extension}.
 *
 * Here's a short example of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $sftp = new \phpseclib4\Net\SFTP('www.domain.tld');
 *    if (!$sftp->login('username', 'password')) {
 *        exit('Login Failed');
 *    }
 *
 *    echo $sftp->pwd() . "\r\n";
 *    $sftp->put('filename.ext', 'hello, world!');
 *    print_r($sftp->nlist());
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2009-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Net;

use phpseclib4\Common\Functions\{Files, Strings};
use phpseclib4\Exception\{
    ConnectionClosedException,
    FileSystemException,
    InvalidArgumentException,
    InvalidModeException,
    InvalidStateException,
    ServiceUnavailableException,
    SSHChannelExitSignalException,
    TimeoutException,
    UnexpectedSFTPPacketException,
    UnexpectedValueException,
    UnsupportedValueException
};
use phpseclib4\Net\SFTP\{
    Attribute,
    FileType,
    OpenFlag,
    OpenFlag5,
    PacketType as SFTPPacketType,
    StatusCode
};
use phpseclib4\Net\SSH2\DisconnectReason;
use phpseclib4\Net\SSH2\MessageType as SSH2MessageType;

use function array_diff;
use function array_keys;
use function array_map;
use function array_merge;
use function array_pop;
use function array_shift;
use function array_slice;
use function array_unshift;
use function count;
use function defined;
use function explode;
use function fclose;
use function feof;
use function fopen;
use function fread;
use function fseek;
use function fstat;
use function fwrite;
use function hrtime;
use function implode;
use function in_array;
use function is_array;
use function is_bool;
use function is_file;
use function is_null;
use function is_object;
use function is_resource;
use function is_string;
use function min;
use function ord;
use function pack;
use function preg_match;
use function preg_replace;
use function rewind;
use function round;
use function stat;
use function str_contains;
use function str_ends_with;
use function str_starts_with;
use function strcasecmp;
use function strcmp;
use function stream_copy_to_stream;
use function stream_get_meta_data;
use function strlen;
use function strval;
use function substr;
use function time;
use function touch;
use function uasort;
use function unpack;

/**
 * Pure-PHP implementations of SFTP.
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
class SFTP extends SSH2
{
    /**
     * SFTP channel constant
     *
     * SSH2::exec() uses 0 and SSH2::read() / SSH2::write() use 1.
     *
     * @see SSH2::send_channel_packet()
     * @see SSH2::get_channel_packet()
     */
    public const CHANNEL = 0x100;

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
     * Reads data from callback:
     * function callback($length) returns string to proceed, null for EOF
     *
     * @see self::put()
     */
    public const SOURCE_CALLBACK = 16;
    /**
     * Resumes an upload
     *
     * @see self::put()
     */
    public const RESUME = 4;
    /**
     * Append a local file to an already existing remote file
     *
     * @see self::put()
     */
    public const RESUME_START = 8;

    /**
     * The Request ID
     *
     * The request ID exists in the off chance that a packet is sent out-of-order.  Of course, this library doesn't support
     * concurrent actions, so it's somewhat academic, here.
     *
     * @see self::_send_sftp_packet()
     */
    private bool $use_request_id = false;

    /**
     * @see self::_get_sftp_packet()
     */
    private int $packet_type = -1;

    /**
     * @see self::_get_sftp_packet()
     */
    private string $packet_buffer = '';

    /**
     * Number of requests whose replies haven't been read yet
     *
     * @see self::precheck()
     */
    private int $pending_replies = 0;

    /**
     * Extensions supported by the server
     *
     * @var array<array-key, string>
     * @see self::_initChannel()
     */
    private array $extensions = [];

    /**
     * Server SFTP version
     *
     * @see self::_initChannel()
     */
    private int $version;

    /**
     * Default Server SFTP version
     *
     * @see self::_initChannel()
     */
    private int $defaultVersion;

    /**
     * Preferred SFTP version
     *
     * @see self::_initChannel()
     */
    private int $preferredVersion = 3;

    /**
     * Current working directory
     *
     * bool(false) means we need to initiate the connection
     * bool(true) means we don't have a string value but no connection initialization is needed
     * otherwise it's a string
     *
     * @see self::realpath()
     * @see self::chdir()
     */
    private string|bool $pwd = false;

    /**
     * @var list<string>
     * @see self::getLog()
     */
    private array $packet_type_log = [];

    /**
     * @var list<string>
     * @see self::getLog()
     */
    private array $packet_log = [];

    /**
     * Real-time log file pointer
     *
     * @see self::_append_log()
     * @var resource|closed-resource
     */
    private mixed $realtime_log_file;

    /**
     * Real-time log file size
     *
     * @see self::_append_log()
     */
    private ?int $realtime_log_size = null;

    /**
     * Real-time log file wrap boolean
     *
     * @see self::_append_log()
     */
    private ?bool $realtime_log_wrap = null;

    /**
     * Current log size
     *
     * Should never exceed self::LOG_MAX_SIZE
     */
    private ?int $log_size = null;

    /**
     * Error information
     *
     * @var list<string>
     * @see self::getSFTPErrors()
     * @see self::getLastSFTPError()
     */
    private array $sftp_errors = [];

    /**
     * Rather than always having to open a directory and close it immediately there after to see if a file is a directory
     * we'll cache the results.
     *
     * @var array<array-key, array<mixed>|\stdClass>
     * @see self::_update_stat_cache()
     * @see self::_remove_from_stat_cache()
     * @see self::_query_stat_cache()
     */
    private array $stat_cache = [];

    /**
     * Max SFTP Packet Size
     *
     * @see self::__construct()
     * @see self::get()
     */
    private readonly int $max_sftp_packet;

    /**
     * Stat Cache Flag
     *
     * @see self::disableStatCache()
     * @see self::enableStatCache()
     */
    private bool $use_stat_cache = true;

    /**
     * @var array<int|string, int|string|true>
     * @see self::_comparator()
     * @see self::setListOrder()
     */
    private array $sortOptions = [];

    /**
     * Canonicalization Flag
     *
     * Determines whether or not paths should be canonicalized before being
     * passed on to the remote server.
     *
     * @see self::enablePathCanonicalization()
     * @see self::disablePathCanonicalization()
     * @see self::realpath()
     */
    private bool $canonicalize_paths = true;

    /**
     * @var array<int, array{packet_type: int, packet: string}>
     * @see self::_get_sftp_packet()
     */
    private array $requestBuffer = [];

    /**
     * Preserve timestamps on file downloads / uploads
     *
     * @see self::get()
     * @see self::put()
     */
    private bool $preserveTime = false;

    /**
     * Arbitrary Length Packets Flag
     *
     * Determines whether or not packets of any length should be allowed.
     * By default, packets are only allowed to be 256 * 1024 bytes
     * (SFTP_MAX_MSG_LENGTH from OpenSSH's sftp-common.h), except for
     * SSH_FXP_NAME packets, which directory listings are sent in, since
     * the server chooses how long those are. They are allowed to be
     * 16 * 1024 * 1024 bytes (SFTP_READDIR_MAXLEN from libssh2)
     *
     * @see self::enableArbitraryLengthPackets()
     * @see self::_get_sftp_packet()
     */
    private bool $allow_arbitrary_length_packets = false;

    /**
     * Was the last packet due to the channels being closed or not?
     *
     * @see self::get()
     * @see self::get_sftp_packet()
     */
    private bool $channel_close = false;

    /**
     * Has the SFTP channel been partially negotiated?
     */
    private bool $partial_init = false;

    private int $queueSize = 32;
    private int $uploadQueueSize = 1024;

    private string $lastErrorResponse;

    /**
     * Connects to an SFTP server
     *
     * @param string|resource $host
     */
    public function __construct(mixed $host, int $port = 22, int $timeout = 10)
    {
        parent::__construct($host, $port, $timeout);

        $this->max_sftp_packet = 1 << 15;

        if (defined('NET_SFTP_QUEUE_SIZE')) {
            $this->queueSize = NET_SFTP_QUEUE_SIZE;
        }
        if (defined('NET_SFTP_UPLOAD_QUEUE_SIZE')) {
            $this->uploadQueueSize = NET_SFTP_UPLOAD_QUEUE_SIZE;
        }
    }

    /**
     * Check a few things before SFTP functions are called
     */
    private function precheck(): void
    {
        if (!($this->bitmap & SSH2::MASK_LOGIN)) {
            throw new InvalidStateException("Function should not be called before you've logged in");
        }

        if ($this->pwd === false) {
            $this->init_sftp_connection();
        }

        // the server still replies to requests that earlier calls stopped waiting for, eg. because they timed out, and
        // since most requests use the same request id, those replies would be taken as replies to this call's requests
        $this->requestBuffer = [];
        while ($this->pending_replies > 0) {
            $this->get_sftp_packet();
        }
    }

    /**
     * Partially initialize an SFTP connection
     */
    private function partial_init_sftp_connection(): void
    {
        // like exec(), this gets the full timeout, whatever logging in or an earlier call used up
        $this->curTimeout = $this->timeout ?: false;
        $this->is_timeout = false;

        try {
            $this->open_sftp_channel();
        } catch (TimeoutException $e) {
            if (!isset($this->server_channels[self::CHANNEL])) {
                // the server can still open the channel, so the next call waits for that instead of opening another one
                $this->channel_status[self::CHANNEL] = SSH2MessageType::CHANNEL_OPEN;
            } elseif ($this->channel_status[self::CHANNEL] != SSH2MessageType::CHANNEL_CLOSE) {
                $this->reset_sftp();
                $this->send_channel_close(self::CHANNEL);
            }
            throw $e;
        }
    }

    /**
     * Opens the SFTP channel and gets the server's SFTP version
     */
    private function open_sftp_channel(): void
    {
        // the channel already has a status if an earlier call timed out while starting SFTP
        switch ($this->channel_status[self::CHANNEL] ?? null) {
            case SSH2MessageType::CHANNEL_OPEN:
                if (!isset($this->server_channels[self::CHANNEL])) {
                    $this->get_channel_packet(self::CHANNEL, true);
                    if (!isset($this->server_channels[self::CHANNEL])) {
                        throw new TimeoutException('Timed out waiting for the server to open the channel');
                    }
                }
                break;
            case SSH2MessageType::CHANNEL_CLOSE:
                // until the server closes the channel too, its late answers would be taken as answers for the new one
                while (!is_bool($this->get_channel_packet(self::CHANNEL, true))) {
                }
                if ($this->isTimeout()) {
                    throw new TimeoutException('Timed out waiting for the server to close the channel');
                }
                // no break
            default:
                unset($this->server_channels[self::CHANNEL]);
                $this->open_channel(self::CHANNEL, true);
        }

        $packet = Strings::packSSH2(
            'CNsbs',
            SSH2MessageType::CHANNEL_REQUEST,
            $this->server_channels[self::CHANNEL],
            'subsystem',
            true,
            'sftp'
        );
        $this->send_binary_packet($packet);

        $this->channel_status[self::CHANNEL] = SSH2MessageType::CHANNEL_REQUEST;

        $response = $this->get_channel_packet(self::CHANNEL, true);
        if ($response === false) {
            // from PuTTY's psftp.exe
            $command = "test -x /usr/lib/sftp-server && exec /usr/lib/sftp-server\n" .
                "test -x /usr/local/lib/sftp-server && exec /usr/local/lib/sftp-server\n" .
                "exec sftp-server";
            // we don't do $this->exec($command, false) because exec() operates on a different channel and plus the SSH_MSG_CHANNEL_OPEN that exec() does
            // is redundant
            $packet = Strings::packSSH2(
                'CNsCs',
                SSH2MessageType::CHANNEL_REQUEST,
                $this->server_channels[self::CHANNEL],
                'exec',
                1,
                $command
            );
            $this->send_binary_packet($packet);

            $this->channel_status[self::CHANNEL] = SSH2MessageType::CHANNEL_REQUEST;

            $response = $this->get_channel_packet(self::CHANNEL, true);
            if ($response === false) {
                throw new UnexpectedValueException('Received failure message when trying to open SFTP channel');
            }
        } elseif ($response === true && $this->isTimeout()) {
            throw new TimeoutException('Attempt to (re)connect timed out');
        }

        $this->channel_status[self::CHANNEL] = SSH2MessageType::CHANNEL_DATA;
        $this->send_sftp_packet(SFTPPacketType::INIT, "\0\0\0\3");

        $response = $this->get_sftp_packet_or_error([SFTPPacketType::VERSION]);

        $this->use_request_id = true;

        [$this->defaultVersion] = Strings::unpackSSH2('N', $response);
        while (!empty($response)) {
            [$key, $value] = Strings::unpackSSH2('ss', $response);
            $this->extensions[$key] = $value;
        }

        $this->partial_init = true;
    }

    /**
     * (Re)initializes the SFTP channel
     */
    private function init_sftp_connection(): void
    {
        if (!$this->partial_init) {
            $this->partial_init_sftp_connection();
        }

        /*
         A Note on SFTPv4/5/6 support:
         <http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-5.1> states the following:

         "If the client wishes to interoperate with servers that support noncontiguous version
          numbers it SHOULD send '3'"

         Given that the server only sends its version number after the client has already done so, the above
         seems to be suggesting that v3 should be the default version.  This makes sense given that v3 is the
         most popular.

         <http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-5.5> states the following;

         "If the server did not send the "versions" extension, or the version-from-list was not included, the
          server MAY send a status response describing the failure, but MUST then close the channel without
          processing any further requests."

         So what do you do if you have a client whose initial SSH_FXP_INIT packet says it implements v3 and
         a server whose initial SSH_FXP_VERSION reply says it implements v4 and only v4?  If it only implements
         v4, the "versions" extension is likely not going to have been sent so version re-negotiation as discussed
         in draft-ietf-secsh-filexfer-13 would be quite impossible.  As such, what \phpseclib4\Net\SFTP would do is close the
         channel and reopen it with a new and updated SSH_FXP_INIT packet.
        */
        $this->version = $this->defaultVersion;
        if (isset($this->extensions['versions']) && (!$this->preferredVersion || $this->preferredVersion !== $this->version)) {
            $versions = explode(',', $this->extensions['versions']);
            $supported = [6, 5, 4];
            if ($this->preferredVersion) {
                $supported = array_diff($supported, [$this->preferredVersion]);
                array_unshift($supported, $this->preferredVersion);
            }
            foreach ($supported as $ver) {
                if (in_array($ver, $versions)) {
                    if ($ver === $this->version) {
                        break;
                    }
                    $this->version = (int) $ver;
                    $packet = Strings::packSSH2('ss', 'version-select', "$ver");
                    $this->send_sftp_packet(SFTPPacketType::EXTENDED, $packet);
                    $response = $this->get_sftp_packet_or_error([SFTPPacketType::STATUS]);
                    [$status] = Strings::unpackSSH2('N', $response);
                    if ($status != StatusCode::OK) {
                        // we can't do $this->throwStatusError($response, $status); because that throws
                        // FileSystemException
                        throw new UnexpectedValueException(
                            'Expected SSH_FX_OK. Got ' . StatusCode::getConstantNameByValue($status)
                        );
                    }
                    break;
                }
            }
        }

        /*
         SFTPv4+ defines a 'newline' extension.  SFTPv3 seems to have unofficial support for it via 'newline@vandyke.com',
         however, I'm not sure what 'newline@vandyke.com' is supposed to do (the fact that it's unofficial means that it's
         not in the official SFTPv3 specs) and 'newline@vandyke.com' / 'newline' are likely not drop-in substitutes for
         one another due to the fact that 'newline' comes with a SSH_FXF_TEXT bitmask whereas it seems unlikely that
         'newline@vandyke.com' would.
        */
        /*
        if (isset($this->extensions['newline@vandyke.com'])) {
            $this->extensions['newline'] = $this->extensions['newline@vandyke.com'];
            unset($this->extensions['newline@vandyke.com']);
        }
        */
        if ($this->version < 2 || $this->version > 6) {
            throw new UnsupportedValueException('The only SFTP versions phpseclib supports are >= 2 and <= 6 - not ' . $this->version);
        }

        $this->pwd = true;
        try {
            $this->pwd = $this->realpath('.');
        } catch (FileSystemException) {
            // without a starting directory only absolute paths can be resolved
            $this->pwd = '';
        } catch (UnexpectedSFTPPacketException $e) {
            if (!$this->canonicalize_paths) {
                throw $e;
            }
            $this->canonicalize_paths = false;
            $this->reset_sftp();
            $this->init_sftp_connection();
            return;
        }

        $this->update_stat_cache($this->pwd, []);
    }

    public function disableStatCache(): void
    {
        $this->use_stat_cache = false;
    }

    public function enableStatCache(): void
    {
        $this->use_stat_cache = true;
    }

    public function clearStatCache(): void
    {
        $this->stat_cache = [];
    }

    public function enablePathCanonicalization(): void
    {
        $this->canonicalize_paths = true;
    }

    /**
     * After this, $sftp->pwd() doesn't return the canonicalized absolute path
     */
    public function disablePathCanonicalization(): void
    {
        $this->canonicalize_paths = false;
    }

    public function enableArbitraryLengthPackets(): void
    {
        $this->allow_arbitrary_length_packets = true;
    }

    public function disableArbitraryLengthPackets(): void
    {
        $this->allow_arbitrary_length_packets = false;
    }

    /**
     * Returns the current directory name
     */
    public function pwd(): string
    {
        $this->precheck();

        return $this->pwd;
    }

    private function throwStatusError(string $response, int $status = -1): FileSystemException
    {
        if ($status === -1) {
            [$status] = Strings::unpackSSH2('N', $response);
        }

        $this->lastErrorResponse = $response;

        $error = StatusCode::getConstantNameByValue($status);

        if ($this->version > 2) {
            [$message] = Strings::unpackSSH2('s', $response);
            $output = "Error from server (SSH_FX_$error)";
            if (strlen($message)) {
                $output .= ": $message";
            }
            return new FileSystemException($output, $status);
        }
        return new FileSystemException("Error from server ($error)", $status);
    }

    private function logError(string $response, int $status, string $filename): void
    {
        $error = 'SSH_FX_' . StatusCode::getConstantNameByValue($status);

        if ($this->version > 2) {
            [$message] = Strings::unpackSSH2('s', $response);
            $this->sftp_errors[] = "$filename ($error): $message";
        } else {
            $this->sftp_errors[] = "$filename ($error)";
        }
    }

    /**
     * Canonicalize the Server-Side Path Name
     *
     * SFTP doesn't provide a mechanism by which the current working directory can be changed, so we'll emulate it.  Returns
     * the absolute (canonicalized) path.
     *
     * If canonicalize_paths has been disabled using disablePathCanonicalization(), $path is returned as-is.
     *
     * @see    self::chdir()
     * @see    self::disablePathCanonicalization()
     */
    public function realpath(string $path): string
    {
        $this->precheck();

        if (!$this->canonicalize_paths) {
            if ($this->pwd === true) {
                return '.';
            }
            if (!strlen($path) || $path[0] !== '/') {
                $path = $this->pwd . '/' . $path;
            }
            $parts = explode('/', $path);
            $afterPWD = [];
            $beforePWD = [];
            foreach ($parts as $part) {
                switch ($part) {
                    //case '': // some SFTP servers /require/ double /'s. see https://github.com/phpseclib/phpseclib/pull/1137
                    case '.':
                        break;
                    case '..':
                        if ($afterPWD !== []) {
                            array_pop($afterPWD);
                        } else {
                            $beforePWD[] = '..';
                        }
                        break;
                    default:
                        $afterPWD[] = $part;
                }
            }
            $beforePWD = count($beforePWD) ? implode('/', $beforePWD) : '.';
            return $beforePWD . '/' . implode('/', $afterPWD);
        }

        if ($this->pwd === true) {
            // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-8.9
            $this->send_sftp_packet(SFTPPacketType::REALPATH, Strings::packSSH2('s', $path));
            $response = $this->get_sftp_packet_or_error([SFTPPacketType::NAME, SFTPPacketType::STATUS]);
            // although SSH_FXP_NAME is implemented differently in SFTPv3 than it is in SFTPv4+, the following
            // should work on all SFTP versions since the only part of the SSH_FXP_NAME packet the following looks
            // at is the first part and that part is defined the same in SFTP versions 3 through 6.
            [, $filename] = Strings::unpackSSH2('Ns', $response);
            return $filename;
        }

        if (
            str_starts_with($path, '/') && !str_ends_with($path, '/') &&
            !str_contains($path, '//') && !str_contains($path, '/.')
        ) {
            return $path;
        }

        if (!strlen($path) || $path[0] !== '/') {
            if ($this->pwd === '') {
                throw new InvalidStateException('Relative paths cannot be resolved because the server did not say what the current directory is');
            }
            $path = $this->pwd . '/' . $path;
        }

        $path = explode('/', $path);
        $new = [];
        foreach ($path as $dir) {
            if (!strlen($dir)) {
                continue;
            }
            switch ($dir) {
                case '..':
                    array_pop($new);
                // no break
                case '.':
                    break;
                default:
                    $new[] = $dir;
            }
        }

        return '/' . implode('/', $new);
    }

    /**
     * Changes the current directory
     */
    public function chdir(string $dir): void
    {
        $this->precheck();

        // assume current dir if $dir is empty
        if ($dir === '') {
            $dir = './';
            // suffix a slash if needed
        } elseif ($dir[-1] !== '/') {
            $dir .= '/';
        }

        $dir = $this->realpath($dir);

        // confirm that $dir is, in fact, a valid directory
        if ($this->use_stat_cache && is_array($this->query_stat_cache($dir))) {
            $this->pwd = $dir;
            return;
        }

        // we could do a stat on the alleged $dir to see if it's a directory but that doesn't tell us
        // the currently logged in user has the appropriate permissions or not. maybe you could see if
        // the file's uid / gid match the currently logged in user's uid / gid but how there's no easy
        // way to get those with SFTP

        $this->send_sftp_packet(SFTPPacketType::OPENDIR, Strings::packSSH2('s', $dir));
        // see SFTP::nlist() for a more thorough explanation of the following
        $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
        $handle = substr($response, 4);
        $this->close_handle($handle);

        $this->update_stat_cache($dir, []);

        $this->pwd = $dir;
    }

    /**
     * Returns a list of files in the given directory
     *
     * @return list<string>
     */
    public function nlist(string $dir = '.', bool $recursive = false): array
    {
        return $this->nlist_helper($dir, $recursive, '');
    }

    /**
     * Helper method for nlist
     *
     * @return list<string>
     */
    private function nlist_helper(string $dir, bool $recursive, string $relativeDir): array
    {
        $files = $this->readlist($dir, false);

        if (!$recursive) {
            return $files;
        }

        $result = [];
        foreach ($files as $value) {
            if ($value == '.' || $value == '..') {
                $result[] = $relativeDir . $value;
                continue;
            }

            $path = $this->realpath($dir . '/' . $value);
            if ($this->use_stat_cache) {
                $is_directory = is_array($this->query_stat_cache($path));
            } else {
                $stat = $this->lstat($dir . '/' . $value);
                $is_directory = $stat['type'] === FileType::DIRECTORY;
            }
            if ($is_directory) {
                try {
                    $temp = $this->nlist_helper($dir . '/' . $value, true, $relativeDir . $value . '/');
                } catch (FileSystemException $e) {
                    $this->logError($this->lastErrorResponse, $e->getCode(), "OPENDIR $path");
                    $temp = [];
                }

                $result = array_merge($result, $temp);
            } else {
                $result[] = $relativeDir . $value;
            }
        }

        return $result;
    }

    /**
     * Returns a detailed list of files in the given directory
     *
     * @param ?\Closure(string, string, array<array-key, int|float|string>):void $onFile Callback invoked for each file found. The parameters are: directory, filename, attributes.
     * @return ($recursive is true ? array<array-key, array<mixed>|\stdClass> : array<array-key, array<array-key, int|float|string>>)
     */
    public function rawlist(string $dir = '.', bool $recursive = false, ?\Closure $onFile = null): array
    {
        return $this->rawlist_helper($dir, $recursive, $onFile, 0);
    }

    /**
     * Helper method for rawlist
     *
     * @param ?\Closure(string, string, array<array-key, int|float|string>):void $onFile Callback invoked for each file found. The parameters are: directory, filename, attributes.
     * @return ($recursive is true ? array<array-key, array<mixed>|\stdClass> : array<array-key, array<array-key, int|float|string>>)
     */
    private function rawlist_helper(string $dir, bool $recursive, ?\Closure $onFile, int $depth): array
    {
        try {
            $files = $this->readlist($dir, true, $onFile);
        } catch (FileSystemException $e) {
            if (!$recursive) {
                throw $e;
            }
            $files = [];
            $this->logError($this->lastErrorResponse, $e->getCode(), "OPENDIR $dir");
        }
        if (!$recursive) {
            return $files;
        }

        foreach ($files as $key => $value) {
            if ($depth !== 0 && $key === '..') {
                unset($files[$key]);
                continue;
            }
            $is_directory = false;
            if ($key !== '.' && $key !== '..') {
                if ($this->use_stat_cache) {
                    $is_directory = is_array($this->query_stat_cache($this->realpath($dir . '/' . $key)));
                } else {
                    $stat = $this->lstat($dir . '/' . $key);
                    $is_directory = $stat['type'] === FileType::DIRECTORY;
                }
            }

            if ($is_directory) {
                $files[$key] = $this->rawlist_helper($dir . '/' . $key, true, $onFile, $depth + 1);
            } else {
                $files[$key] = (object) $value;
            }
        }

        return $files;
    }

    /**
     * Reads a list, be it detailed or not, of files in the given directory
     *
     * @param null|\Closure(string, string, array<array-key, int|float|string>):void $onFile Callback invoked for each file found. The parameters are: directory, filename, attributes.
     * @return ($raw is true ? array<array-key, array<array-key, int|float|string>> : list<string>)
     */
    private function readlist(string $dir, bool $raw = true, ?\Closure $onFile = null): array
    {
        $this->precheck();

        $dir = $this->realpath($dir . '/');

        // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-8.1.2
        $this->send_sftp_packet(SFTPPacketType::OPENDIR, Strings::packSSH2('s', $dir));
        $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
        // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-9.2
        // since 'handle' is the last field in the SSH_FXP_HANDLE packet, we'll just remove the first four bytes that
        // represent the length of the string and leave it at that
        $handle = substr($response, 4);

        $this->update_stat_cache($dir, []);

        $contents = [];
        while (true) {
            // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-8.2.2
            // why multiple SSH_FXP_READDIR packets would be sent when the response to a single one can span arbitrarily many
            // SSH_MSG_CHANNEL_DATA messages is not known to me.
            $this->send_sftp_packet(SFTPPacketType::READDIR, Strings::packSSH2('s', $handle));
            $response = $this->get_sftp_packet_or_error([SFTPPacketType::NAME, SFTPPacketType::STATUS], StatusCode::EOF);
            if ($this->packet_type === SFTPPacketType::STATUS) {
                break;
            }
            $offset = 0;
            [$count] = Strings::unpackSSH2At('N', $response, $offset);
            for ($i = 0; $i < $count; $i++) {
                [$shortname] = Strings::unpackSSH2At('s', $response, $offset);
                // SFTPv4 "removed the long filename from the names structure-- it can now be
                //         built from information available in the attrs structure."
                if ($this->version < 4) {
                    [$longname] = Strings::unpackSSH2At('s', $response, $offset);
                }
                $attributes = self::parseAttributesAt($this->version, $response, $offset);
                if (!isset($attributes['type']) && $this->version < 4) {
                    $fileType = self::parseLongname($longname);
                    if ($fileType) {
                        $attributes['type'] = $fileType;
                    }
                }
                // a file name can't be empty or contain a slash or a null byte so if one does then the server is either broken or
                // malicious. skipping it means it can't be used to build a path outside of the directory that's being listed
                if ($shortname === '' || str_contains($shortname, '/') || str_contains($shortname, "\0")) {
                    continue;
                }
                $contents[$shortname] = $attributes + ['filename' => $shortname];

                if (isset($attributes['type']) && $attributes['type'] == FileType::DIRECTORY && ($shortname != '.' && $shortname != '..')) {
                    $this->update_stat_cache($dir . '/' . $shortname, []);
                } else {
                    $temp = $shortname == '..' ?
                        $this->realpath($dir . '/..') . '/.' :
                        $dir . '/' . $shortname;
                    $this->update_stat_cache($temp, (object) ['lstat' => $attributes]);
                }
                // SFTPv6 has an optional boolean end-of-list field, but we'll ignore that, since the
                // final SSH_FXP_STATUS packet should tell us that, already.

                if ($onFile !== null) {
                    $onFile($dir, $shortname, $attributes);
                }
            }
        }

        $this->close_handle($handle);

        if (count($this->sortOptions)) {
            uasort($contents, $this->comparator(...));
        }

        return $raw ? $contents : array_map(strval(...), array_keys($contents));
    }

    /**
     * Compares two rawlist entries using parameters set by setListOrder()
     *
     * Intended for use with uasort()
     *
     * @param array<array-key, int|float|string> $a
     * @param array<array-key, int|float|string> $b
     */
    private function comparator(array $a, array $b): int
    {
        switch (true) {
            case $a['filename'] === '.' || $b['filename'] === '.':
                if ($a['filename'] === $b['filename']) {
                    return 0;
                }
                return $a['filename'] === '.' ? -1 : 1;
            case $a['filename'] === '..' || $b['filename'] === '..':
                if ($a['filename'] === $b['filename']) {
                    return 0;
                }
                return $a['filename'] === '..' ? -1 : 1;
            case isset($a['type']) && $a['type'] === FileType::DIRECTORY:
                if (!isset($b['type'])) {
                    return 1;
                }
                if ($b['type'] !== $a['type']) {
                    return -1;
                }
                break;
            case isset($b['type']) && $b['type'] === FileType::DIRECTORY:
                return 1;
        }
        foreach ($this->sortOptions as $sort => $order) {
            if (!isset($a[$sort]) || !isset($b[$sort])) {
                if (isset($a[$sort])) {
                    return -1;
                }
                if (isset($b[$sort])) {
                    return 1;
                }
                return 0;
            }
            switch ($sort) {
                case 'filename':
                case 'owner':
                case 'group':
                    $result = $sort === 'filename' ? strcasecmp($a[$sort], $b[$sort]) : strcmp($a[$sort], $b[$sort]);
                    if ($result) {
                        return $order === SORT_DESC ? -$result : $result;
                    }
                    break;
                case 'mode':
                    $a[$sort] &= 0o7777;
                    $b[$sort] &= 0o7777;
                // no break
                default:
                    if ($a[$sort] === $b[$sort]) {
                        break;
                    }
                    return $order === SORT_ASC ? $a[$sort] - $b[$sort] : $b[$sort] - $a[$sort];
            }
        }
        return 0;
    }

    /**
     * Defines how nlist() and rawlist() will be sorted - if at all.
     *
     * If sorting is enabled directories and files will be sorted independently with
     * directories appearing before files in the resultant array that is returned.
     *
     * Any parameter returned by stat is a valid sort parameter for this function.
     * Filename comparisons are case insensitive.
     *
     * Examples:
     *
     * $sftp->setListOrder('filename', SORT_ASC);
     * $sftp->setListOrder('size', SORT_DESC, 'filename', SORT_ASC);
     * $sftp->setListOrder(true);
     *    Separates directories from files but doesn't do any sorting beyond that
     * $sftp->setListOrder();
     *    Don't do any sort of sorting
     */
    public function setListOrder(string|int|bool ...$args): void
    {
        $this->sortOptions = [];
        if ($args === []) {
            return;
        }
        $len = count($args) & 0x7FFFFFFE;
        for ($i = 0; $i < $len; $i += 2) {
            $this->sortOptions[$args[$i]] = $args[$i + 1];
        }
        if (!count($this->sortOptions)) {
            $this->sortOptions = ['bogus' => true];
        }
    }

    /**
     * Save files / directories to cache
     *
     * @param \stdClass|array<mixed> $value
     */
    private function update_stat_cache(string $path, object|array $value): void
    {
        if ($this->use_stat_cache === false) {
            return;
        }

        // preg_replace('#^/|/(?=/)|/$#', '', $dir) == str_replace('//', '/', trim($path, '/'))
        $dirs = explode('/', preg_replace('#^/|/(?=/)|/$#', '', $path));

        $temp = &$this->stat_cache;
        $max = count($dirs) - 1;
        foreach ($dirs as $i => $dir) {
            // if $temp is an object that means one of two things.
            //  1. a file was deleted and changed to a directory behind phpseclib's back
            //  2. it's a symlink. when lstat is done it's unclear what it's a symlink to
            if (is_object($temp)) {
                $temp = [];
            }
            $temp[$dir] ??= [];
            if ($i === $max) {
                if (is_object($temp[$dir]) && is_object($value)) {
                    if (!isset($value->stat) && isset($temp[$dir]->stat)) {
                        $value->stat = $temp[$dir]->stat;
                    }
                    if (!isset($value->lstat) && isset($temp[$dir]->lstat)) {
                        $value->lstat = $temp[$dir]->lstat;
                    }
                }
                $temp[$dir] = $value;
                break;
            }
            $temp = &$temp[$dir];
        }
    }

    /**
     * Remove files / directories from cache
     */
    private function remove_from_stat_cache(string $path): void
    {
        $dirs = explode('/', preg_replace('#^/|/(?=/)|/$#', '', $path));

        $temp = &$this->stat_cache;
        $max = count($dirs) - 1;
        foreach ($dirs as $i => $dir) {
            if (!is_array($temp)) {
                return;
            }
            if ($i === $max) {
                unset($temp[$dir]);
                return;
            }
            if (!isset($temp[$dir])) {
                return;
            }
            $temp = &$temp[$dir];
        }
    }

    /**
     * Checks cache for path
     *
     * Returns object for files, array for directories and null if it's neither
     *
     * @return \stdClass|array<array-key, array<mixed>|\stdClass>|null
     */
    private function query_stat_cache(string $path): object|array|null
    {
        $dirs = explode('/', preg_replace('#^/|/(?=/)|/$#', '', $path));

        $temp = $this->stat_cache;
        foreach ($dirs as $dir) {
            if (!is_array($temp)) {
                return null;
            }
            if (!isset($temp[$dir])) {
                return null;
            }
            $temp = $temp[$dir];
        }
        return $temp;
    }

    /**
     * Returns general information about a file.
     *
     * Returns an array on success; throws an exception on failure.
     *
     * @return array{
     *     type: int,
     *     size?: int|float,
     *     uid?: int,
     *     gid?: int,
     *     mode?: int,
     *     atime?: int|float,
     *     atime-nseconds?: int,
     *     createtime?: int|float,
     *     createtime-nseconds?: int,
     *     mtime?: int|float,
     *     mtime-nseconds?: int,
     *     owner?: string,
     *     group?: string,
     *     allocation-size?: int|float,
     *     mime-type?: string,
     *     link-count?: int,
     *     untranslated-name?: string,
     *     ctime?: int|float,
     *     ctime-nseconds?: int,
     *     ...
     * }
     */
    public function stat(string $filename): array
    {
        $this->precheck();

        $filename = $this->realpath($filename);

        if ($this->use_stat_cache) {
            $result = $this->query_stat_cache($filename);
            if (is_array($result) && isset($result['.']) && isset($result['.']->stat)) {
                return $result['.']->stat;
            }
            if (is_object($result) && isset($result->stat)) {
                return $result->stat;
            }
        }

        try {
            $stat = $this->stat_helper($filename, SFTPPacketType::STAT);
        } catch (\Exception $e) {
            $this->remove_from_stat_cache($filename);
            throw $e;
        }
        if (isset($stat['type'])) {
            if ($stat['type'] == FileType::DIRECTORY) {
                $filename .= '/.';
            }
            $this->update_stat_cache($filename, (object) ['stat' => $stat]);
            return $stat;
        }

        $stat['type'] = $this->get_type_by_opendir($filename);
        // an unknown type isn't cached so that it's asked for again
        if ($stat['type'] === FileType::DIRECTORY) {
            $this->update_stat_cache("$filename/.", (object) ['stat' => $stat]);
        }

        return $stat;
    }

    /**
     * Returns general information about a file or symbolic link.
     *
     * Returns an array on success and false otherwise.
     *
     * @return array{
     *     type: int,
     *     size?: int|float,
     *     uid?: int,
     *     gid?: int,
     *     mode?: int,
     *     atime?: int|float,
     *     atime-nseconds?: int,
     *     createtime?: int|float,
     *     createtime-nseconds?: int,
     *     mtime?: int|float,
     *     mtime-nseconds?: int,
     *     owner?: string,
     *     group?: string,
     *     allocation-size?: int|float,
     *     mime-type?: string,
     *     link-count?: int,
     *     untranslated-name?: string,
     *     ctime?: int|float,
     *     ctime-nseconds?: int,
     *     ...
     * }
     */
    public function lstat(string $filename): array
    {
        $this->precheck();

        $filename = $this->realpath($filename);

        if ($this->use_stat_cache) {
            $result = $this->query_stat_cache($filename);
            if (is_array($result) && isset($result['.']) && isset($result['.']->lstat)) {
                return $result['.']->lstat;
            }
            if (is_object($result) && isset($result->lstat)) {
                return $result->lstat;
            }
        }

        try {
            $lstat = $this->stat_helper($filename, SFTPPacketType::LSTAT);
        } catch (\Exception $e) {
            $this->remove_from_stat_cache($filename);
            throw $e;
        }
        if (isset($lstat['type'])) {
            if ($lstat['type'] == FileType::DIRECTORY) {
                $filename .= '/.';
            }
            $this->update_stat_cache($filename, (object) ['lstat' => $lstat]);
            return $lstat;
        }

        try {
            $this->readlink($filename);
            $lstat['type'] = FileType::SYMLINK;
        } catch (FileSystemException) {
            // READLINK needs no more access than the LSTAT that worked, so the file isn't a symlink, which OPENDIR
            // would have followed
            $lstat['type'] = $this->get_type_by_opendir($filename);
        }
        // an unknown type isn't cached so that it's asked for again
        if ($lstat['type'] !== FileType::UNKNOWN) {
            $this->update_stat_cache($lstat['type'] === FileType::DIRECTORY ? "$filename/." : $filename, (object) ['lstat' => $lstat]);
        }

        return $lstat;
    }

    /**
     * Gets the type of a file whose attributes don't include it
     *
     * A file that can be opened as a directory is one. Anything else is unknown: SFTPv3 servers report every OPENDIR
     * failure as SSH_FX_FAILURE, whether the file isn't a directory or can't be read, and SSH_FX_NOT_A_DIRECTORY
     * (SFTPv5+) doesn't say which of the other types it is.
     */
    private function get_type_by_opendir(string $path): int
    {
        $this->send_sftp_packet(SFTPPacketType::OPENDIR, Strings::packSSH2('s', $path));
        try {
            $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
        } catch (FileSystemException) {
            return FileType::UNKNOWN;
        }
        $this->close_handle(substr($response, 4));

        return FileType::DIRECTORY;
    }

    /**
     * Returns general information about a file or symbolic link
     *
     * Determines information without calling SFTP::realpath().
     * The second parameter can be either SFTPPacketType::STAT or SFTPPacketType::LSTAT.
     *
     * @return array{
     *     type?: int,
     *     size?: int|float,
     *     uid?: int,
     *     gid?: int,
     *     mode?: int,
     *     atime?: int|float,
     *     atime-nseconds?: int,
     *     createtime?: int|float,
     *     createtime-nseconds?: int,
     *     mtime?: int|float,
     *     mtime-nseconds?: int,
     *     owner?: string,
     *     group?: string,
     *     allocation-size?: int|float,
     *     mime-type?: string,
     *     link-count?: int,
     *     untranslated-name?: string,
     *     ctime?: int|float,
     *     ctime-nseconds?: int,
     *     ...
     * }
     */
    private function stat_helper(string $filename, int $type): array
    {
        // SFTPv4+ adds an additional 32-bit integer field - flags - to the following:
        $packet = Strings::packSSH2('s', $filename);
        $this->send_sftp_packet($type, $packet);
        $response = $this->get_sftp_packet_or_error([SFTPPacketType::ATTRS, SFTPPacketType::STATUS]);
        return self::parseAttributes($this->version, $response);
    }

    /**
     * Truncates a file to a given length
     */
    public function truncate(string $filename, int $new_size): void
    {
        $this->precheck();

        $attr = Strings::packSSH2('NQ', Attribute::SIZE, $new_size);

        $this->setstat($filename, $attr, false);
    }

    /**
     * Sets access and modification time of file.
     *
     * If the file does not exist, it will be created.
     */
    public function touch(string $filename, ?int $time = null, ?int $atime = null): void
    {
        $this->precheck();

        $filename = $this->realpath($filename);

        $time ??= time();
        $atime ??= $time;

        $attr = $this->version < 4 ?
            pack('N3', Attribute::ACCESSTIME, $atime, $time) :
            Strings::packSSH2('NQ2', Attribute::ACCESSTIME | Attribute::MODIFYTIME, $atime, $time);

        $packet = Strings::packSSH2('s', $filename);
        $packet .= $this->version >= 5 ?
            pack('N2', 0, OpenFlag5::OPEN_EXISTING) :
            pack('N', OpenFlag::WRITE | OpenFlag::CREATE | OpenFlag::EXCL);
        $packet .= $attr;

        $this->send_sftp_packet(SFTPPacketType::OPEN, $packet);
        try {
            $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
            // the file didn't exist and was created with the desired times
            $this->close_handle(substr($response, 4));
            return;
        } catch (FileSystemException) {
            // the file already exists so its times will need to be set
        }

        $this->setstat($filename, $attr, false);
    }

    /**
     * Changes file or directory owner
     *
     * $uid should be an int for SFTPv3 and a string for SFTPv4+. Ideally the string
     * would be of the form "user@dns_domain" but it does not need to be.
     * `$sftp->getSupportedVersions()['version']` will return the specific version
     * that's being used.
     */
    public function chown(string $filename, int|string $uid, bool $recursive = false): void
    {
        $this->precheck();

        /*
         quoting <https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-13#section-7.5>,

         "To avoid a representation that is tied to a particular underlying
          implementation at the client or server, the use of UTF-8 strings has
          been chosen.  The string should be of the form "user@dns_domain".
          This will allow for a client and server that do not use the same
          local representation the ability to translate to a common syntax that
          can be interpreted by both.  In the case where there is no
          translation available to the client or server, the attribute value
          must be constructed without the "@"."

         phpseclib _could_ auto append the dns_domain to $uid BUT what if it shouldn't
         have one? phpseclib would have no way of knowing so rather than guess phpseclib
         will just use whatever value the user provided
        */

        $attr = $this->version < 4 ?
            // quoting <http://www.kernel.org/doc/man-pages/online/pages/man2/chown.2.html>,
            // "if the owner or group is specified as -1, then that ID is not changed"
            pack('N3', Attribute::UIDGID, $uid, -1) :
            // quoting <https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-13#section-7.5>,
            // "If either the owner or group field is zero length, the field should be
            //  considered absent, and no change should be made to that specific field
            //  during a modification operation"
            Strings::packSSH2('Nss', Attribute::OWNERGROUP, $uid, '');

        $this->setstat($filename, $attr, $recursive);
    }

    /**
     * Changes file or directory group
     *
     * $gid should be an int for SFTPv3 and a string for SFTPv4+. Ideally the string
     * would be of the form "user@dns_domain" but it does not need to be.
     * `$sftp->getSupportedVersions()['version']` will return the specific version
     * that's being used.
     */
    public function chgrp(string $filename, int|string $gid, bool $recursive = false): void
    {
        $this->precheck();

        $attr = $this->version < 4 ?
            pack('N3', Attribute::UIDGID, -1, $gid) :
            Strings::packSSH2('Nss', Attribute::OWNERGROUP, '', $gid);

        $this->setstat($filename, $attr, $recursive);
    }

    /**
     * Set permissions on a file
     */
    public function chmod(string $filename, int $mode, bool $recursive = false): void
    {
        $this->precheck();

        $attr = pack('N2', Attribute::PERMISSIONS, $mode & 0o7777);
        $this->setstat($filename, $attr, $recursive);
    }

    /**
     * Sets information about a file
     */
    private function setstat(string $filename, string $attr, bool $recursive): void
    {
        $filename = $this->realpath($filename);

        $this->remove_from_stat_cache($filename);

        if ($recursive) {
            $files = [];
            $this->setstat_recursive($filename, $attr, $files);
            $this->read_put_responses_files($files);
            return;
        }

        $packet = Strings::packSSH2('s', $filename);
        $packet .= $this->version >= 4 ?
            pack('a*Ca*', substr($attr, 0, 4), FileType::UNKNOWN, substr($attr, 4)) :
            $attr;
        $this->send_sftp_packet(SFTPPacketType::SETSTAT, $packet);

        /*
         "Because some systems must use separate system calls to set various attributes, it is possible that a failure
          response will be returned, but yet some of the attributes may be have been successfully modified.  If possible,
          servers SHOULD avoid this situation; however, clients MUST be aware that this is possible."

          -- http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-8.6
        */
        $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);
    }

    /**
     * Recursively sets information on directories on the SFTP server
     *
     * Minimizes directory lookups and SSH_FXP_STATUS requests for speed.
     *
     * @param list<string> $files
     */
    private function setstat_recursive(string $path, string $attr, array &$files): void
    {
        $this->read_put_responses_files($files);

        try {
            // try to open $path as a directory
            $entries = $this->readlist($path, true);
        } catch (FileSystemException $e) {
            $this->logError($this->lastErrorResponse, $e->getCode(), "OPENDIR $path");
            // if it can't be opened assume it's a file
            try {
                $this->setstat($path, $attr, false);
            } catch (FileSystemException $e) {
                $this->logError($this->lastErrorResponse, $e->getCode(), "SETSTAT $path");
            }
            return;
        }

        // normally $entries would have at least . and .. but it might not if the directories
        // permissions didn't allow reading
        if ($entries === []) {
            throw new UnexpectedValueException('Directory has zero entries - it should have at least . and ..');
        }

        unset($entries['.'], $entries['..']);
        foreach ($entries as $filename => $props) {
            if (!isset($props['type'])) {
                throw new UnexpectedValueException('Unable to determine the "type');
            }

            $temp = $path . '/' . $filename;
            if ($props['type'] == FileType::SYMLINK) {
                continue;
            } elseif ($props['type'] == FileType::DIRECTORY) {
                $this->setstat_recursive($temp, $attr, $files);
            } else {
                $packet = Strings::packSSH2('s', $temp);
                $packet .= $this->version >= 4 ?
                    pack('Ca*', FileType::UNKNOWN, $attr) :
                    $attr;
                $this->send_sftp_packet(SFTPPacketType::SETSTAT, $packet);

                $files[] = (string) $filename;
                if (count($files) >= $this->queueSize) {
                    $this->read_put_responses_files($files);
                }
            }
        }

        $packet = Strings::packSSH2('s', $path);
        $packet .= $this->version >= 4 ?
            pack('Ca*', FileType::UNKNOWN, $attr) :
            $attr;
        $this->send_sftp_packet(SFTPPacketType::SETSTAT, $packet);

        $files[] = $path;
        if (count($files) >= $this->queueSize) {
            $this->read_put_responses_files($files);
        }
    }

    /**
     * Return the target of a symbolic link
     */
    public function readlink(string $link): string
    {
        $this->precheck();

        $link = $this->realpath($link);

        $this->send_sftp_packet(SFTPPacketType::READLINK, Strings::packSSH2('s', $link));
        $response = $this->get_sftp_packet_or_error([SFTPPacketType::NAME, SFTPPacketType::STATUS]);

        [$count] = Strings::unpackSSH2('N', $response);
        if (!$count) {
            throw new FileSystemException('The file in question is not a symlink');
        }

        [$filename] = Strings::unpackSSH2('s', $response);

        return $filename;
    }

    /**
     * Create a symlink
     *
     * symlink() creates a symbolic link to the existing $target with the specified name $link.
     */
    public function symlink(string $target, string $link): void
    {
        $this->precheck();

        $link = $this->realpath($link);

        /* quoting https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-09#section-12.1 :

           Changed the SYMLINK packet to be LINK and give it the ability to
           create hard links.  Also change it's packet number because many
           implementation implemented SYMLINK with the arguments reversed.
           Hopefully the new argument names make it clear which way is which.
        */
        if ($this->version === 6) {
            $type = SFTPPacketType::LINK;
            $packet = Strings::packSSH2('ssC', $link, $target, 1);
        } else {
            $type = SFTPPacketType::SYMLINK;
            /* quoting http://bxr.su/OpenBSD/usr.bin/ssh/PROTOCOL#347 :

               3.1. sftp: Reversal of arguments to SSH_FXP_SYMLINK

               When OpenSSH's sftp-server was implemented, the order of the arguments
               to the SSH_FXP_SYMLINK method was inadvertently reversed. Unfortunately,
               the reversal was not noticed until the server was widely deployed. Since
               fixing this to follow the specification would cause incompatibility, the
               current order was retained. For correct operation, clients should send
               SSH_FXP_SYMLINK as follows:

                   uint32      id
                   string      targetpath
                   string      linkpath */
            $packet = str_starts_with($this->server_identifier, 'SSH-2.0-OpenSSH') ?
                Strings::packSSH2('ss', $target, $link) :
                Strings::packSSH2('ss', $link, $target);
        }
        $this->send_sftp_packet($type, $packet);
        $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);
    }

    /**
     * Creates a directory.
     */
    public function mkdir(string $dir, int $mode = -1, bool $recursive = false): void
    {
        $this->precheck();

        $dir = $this->realpath($dir);
        // if the fully expanded directory is already a directory then trying to
        // create it anew would result in an exception being thrown. at least if
        // it weren't for the following line
        if ($this->is_dir($dir)) {
            return;
        }

        if ($recursive) {
            $dirs = explode('/', preg_replace('#/(?=/)|/$#', '', $dir));
            if (empty($dirs[0])) {
                array_shift($dirs);
                $dirs[0] = '/' . $dirs[0];
            }
            for ($i = 0; $i < count($dirs); $i++) {
                $temp = array_slice($dirs, 0, $i + 1);
                $temp = implode('/', $temp);
                try {
                    $this->mkdir_helper($temp, $mode);
                } catch (\Exception $e) {
                    // if we're trying to create /home/user/path/to/whatever and /home/user already exists,
                    // exceptions will be thrown, but that doesn't mean we can't try successive directories
                    // until we succeed
                    if ($i === count($dirs) - 1) {
                        throw $e;
                    }
                }
            }
            return;
        }

        $this->mkdir_helper($dir, $mode);
    }

    /**
     * Helper function for directory creation
     */
    private function mkdir_helper(string $dir, int $mode): void
    {
        // send SSH_FXP_MKDIR without any attributes (that's what the \0\0\0\0 is doing)
        $this->send_sftp_packet(SFTPPacketType::MKDIR, Strings::packSSH2('s', $dir) . "\0\0\0\0");
        $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);

        if ($mode !== -1) {
            $this->chmod($dir, $mode);
        }
    }

    /**
     * Removes a directory.
     */
    public function rmdir(string $dir): void
    {
        $this->precheck();

        $dir = $this->realpath($dir);

        $this->send_sftp_packet(SFTPPacketType::RMDIR, Strings::packSSH2('s', $dir));
        $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);

        $this->remove_from_stat_cache($dir);
        // the following will do a soft delete, which would be useful if you deleted a file
        // and then tried to do a stat on the deleted file. the above, in contrast, does
        // a hard delete
        //$this->update_stat_cache($dir, null);
    }

    /**
     * Uploads a file to the SFTP server.
     *
     * By default, SFTP::put() does not read from the local filesystem.  $data is dumped directly into $remote_file.
     * So, for example, if you set $data to 'filename.ext' and then do SFTP::get(), you will get a file, twelve bytes
     * long, containing 'filename.ext' as its contents.
     *
     * Setting $mode to self::SOURCE_LOCAL_FILE will change the above behavior.  With self::SOURCE_LOCAL_FILE, $remote_file will
     * contain as many bytes as filename.ext does on your local filesystem.  If your filename.ext is 1MB then that is how
     * large $remote_file will be, as well.
     *
     * Setting $mode to self::SOURCE_CALLBACK will use $data as callback function, which gets only one parameter -- number
     * of bytes to return, and returns a string if there is some data or null if there is no more data
     *
     * If $data is a resource then it'll be used as a resource instead.
     *
     * Currently, only binary mode is supported.  As such, if the line endings need to be adjusted, you will need to take
     * care of that, yourself.
     *
     * $mode can take an additional two parameters - self::RESUME and self::RESUME_START. These are bitwise AND'd with
     * $mode. So if you want to resume upload of a 300mb file on the local file system you'd set $mode to the following:
     *
     * self::SOURCE_LOCAL_FILE | self::RESUME
     *
     * If you wanted to simply append the full contents of a local file to the full contents of a remote file you'd replace
     * self::RESUME with self::RESUME_START.
     *
     * If $mode & (self::RESUME | self::RESUME_START) then self::RESUME_START will be assumed.
     *
     * $start and $local_start give you more fine grained control over this process and take precedence over self::RESUME
     * when they're non-negative. ie. $start could let you write at the end of a file (like self::RESUME) or in the middle
     * of one. $local_start could let you start your reading from the end of a file (like self::RESUME_START) or in the
     * middle of one.
     *
     * Setting $local_start to > 0 or $mode | self::RESUME_START doesn't do anything unless $mode | self::SOURCE_LOCAL_FILE.
     *
     * {@internal ASCII mode for SFTPv4/5/6 can be supported by adding a new function - SFTP::setMode().}
     *
     * @param  resource|string|\Closure $data
     */
    public function put(
        string $remote_file,
        #[\SensitiveParameter] mixed $data,
        int $mode = self::SOURCE_STRING,
        int $start = -1,
        int $local_start = -1,
        ?\Closure $progressCallback = null
    ): void {
        $this->precheck();

        $remote_file = $this->realpath($remote_file);

        $this->remove_from_stat_cache($remote_file);

        if ($this->version >= 5) {
            $flags = OpenFlag5::OPEN_OR_CREATE;
        } else {
            $flags = OpenFlag::WRITE | OpenFlag::CREATE;
            // according to the SFTP specs, OpenFlag::APPEND should "force all writes to append data at the end of the file."
            // in practice, it doesn't seem to do that.
            //$flags|= ($mode & self::RESUME) ? OpenFlag::APPEND : OpenFlag::TRUNCATE;
        }

        if ($start >= 0) {
            $offset = $start;
        } elseif ($mode & (self::RESUME | self::RESUME_START)) {
            // if OpenFlag::APPEND worked as it should _size() wouldn't need to be called
            $stat = $this->stat($remote_file);
            $offset = $stat['size'] ?: 0;
        } else {
            $offset = 0;
            if ($this->version >= 5) {
                $flags = OpenFlag5::CREATE_TRUNCATE;
            } else {
                $flags |= OpenFlag::TRUNCATE;
            }
        }

        $this->remove_from_stat_cache($remote_file);

        $packet = Strings::packSSH2('s', $remote_file);
        $packet .= $this->version >= 5 ?
            pack('N3', 0, $flags, 0) :
            pack('N2', $flags, 0);
        $this->send_sftp_packet(SFTPPacketType::OPEN, $packet);
        $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
        $handle = substr($response, 4);

        // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-8.2.3
        $dataCallback = false;
        switch (true) {
            case $mode & self::SOURCE_CALLBACK:
                if (!$data instanceof \Closure) {
                    throw new InvalidArgumentException("\$data should be a Closure if you specify SOURCE_CALLBACK flag");
                }
                $dataCallback = $data;
                // do nothing
                break;
            case is_resource($data):
                $mode &= ~self::SOURCE_LOCAL_FILE;
                $info = stream_get_meta_data($data);
                // @phpstan-ignore isset.offset (Some stream wrappers omit wrapper_type; preserve the runtime guard.)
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
                $fp = Files::open($data, 'rb');
        }

        if (isset($fp)) {
            $stat = fstat($fp);
            $size = !empty($stat) ? $stat['size'] : 0;

            if ($local_start >= 0) {
                fseek($fp, $local_start);
                $size -= $local_start;
            } elseif ($mode & self::RESUME) {
                fseek($fp, $offset);
                $size -= $offset;
            }
        } elseif ($dataCallback) {
            $size = 0;
        } else {
            $size = strlen($data);
        }

        $sent = 0;
        $failed = false;
        $size = $size < 0 ? ($size & 0x7FFFFFFF) + 0x80000000 : $size;

        $sftp_packet_size = $this->max_sftp_packet;
        // make the SFTP packet be exactly the SFTP packet size by including the bytes in the PacketType::WRITE packets "header"
        $sftp_packet_size -= strlen($handle) + 25;
        $i = 0;
        $j = 0;
        while ($dataCallback || ($size === 0 || $sent < $size)) {
            if ($dataCallback) {
                $temp = $dataCallback($sftp_packet_size);
                if (is_null($temp)) {
                    break;
                }
            } else {
                $temp = isset($fp) ? fread($fp, $sftp_packet_size) : substr($data, $sent, $sftp_packet_size);
                if ($temp === false || $temp === '') {
                    $failed = isset($fp) && ($temp === false || !feof($fp));
                    break;
                }
            }

            $subtemp = $offset + $sent;
            $packet = pack('Na*N3a*', strlen($handle), $handle, (int) ($subtemp / 4294967296), $subtemp, strlen($temp), $temp);
            try {
                $this->send_sftp_packet(SFTPPacketType::WRITE, $packet, $j);
            } catch (\Exception $e) {
                if ($mode & self::SOURCE_LOCAL_FILE) {
                    // @phpstan-ignore variable.undefined (SOURCE_CALLBACK and SOURCE_LOCAL_FILE select mutually exclusive input sources.)
                    fclose($fp);
                }
                throw $e;
            }
            $sent += strlen($temp);
            if ($progressCallback !== null) {
                $progressCallback($sent);
            }

            $i++;
            $j++;
            if ($i === $this->uploadQueueSize) {
                $this->read_put_responses_count($i);
            }
        }

        try {
            $this->read_put_responses_count($i);
        } catch (\Exception $e) {
            throw $e;
        } finally {
            if (($mode & self::SOURCE_LOCAL_FILE) && isset($fp) && is_resource($fp)) {
                fclose($fp);
            }
            $this->close_handle($handle);
        }

        if ($failed) {
            throw new FileSystemException('Unable to read the data to upload');
        }

        if (($mode & SFTP::SOURCE_LOCAL_FILE) && $this->preserveTime) {
            $stat = stat($data);
            $attr = $this->version < 4 ?
                pack('N3', Attribute::ACCESSTIME, $stat['atime'], $stat['mtime']) :
                Strings::packSSH2('NQ2', Attribute::ACCESSTIME | Attribute::MODIFYTIME, $stat['atime'], $stat['mtime']);
            $this->setstat($remote_file, $attr, false);
        }
    }

    /**
     * Reads multiple successive SSH_FXP_WRITE responses
     *
     * Sending an SSH_FXP_WRITE packet and immediately reading its response isn't as efficient as blindly sending out $i
     * SSH_FXP_WRITEs, in succession, and then reading $i responses.
     *
     * @param list<string>|null $files
     */
    private function read_responses(int $i, ?array $files = null): void
    {
        $size = $files === null ? 0 : count($files);
        while ($i-- > 0) {
            $response = $this->get_sftp_packet();
            if ($this->packet_type !== SFTPPacketType::STATUS) {
                throw new UnexpectedValueException(
                    'Expected SSH_FXP_STATUS. Got packet type: SSH_FXP_' .
                    SFTPPacketType::getConstantNameByValue($this->packet_type)
                );
            }
            [$status] = Strings::unpackSSH2('N', $response);
            if ($status != StatusCode::OK) {
                if ($files === null) {
                    throw $this->throwStatusError($response, $status);
                }
                $this->logError($response, $status, $files[$size - 1 - $i] ?? '');
            }
        }
    }

    /**
     * @param list<string> $files
     */
    private function read_put_responses_files(array &$files): void
    {
        $this->read_responses(count($files), $files);
        $files = [];
    }

    private function read_put_responses_count(int &$count): void
    {
        $this->read_responses($count);
        $count = 0;
    }

    private function close_handle(string $handle): void
    {
        $this->send_sftp_packet(SFTPPacketType::CLOSE, pack('Na*', strlen($handle), $handle));
        // "The client MUST release all resources associated with the handle regardless of the status."
        //  -- http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-8.1.3
        $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);
    }

    /**
     * Downloads a file from the SFTP server.
     *
     * Returns a string containing the contents of $remote_file if $local_file is left undefined.
     * If $local_file is defined, writes the file locally and returns null.
     *
     * $offset and $length can be used to download files in chunks.
     *
     * $local_file can be a file name, a resource or a \Closure. Strings are always treated as file names, even if they're
     * the name of a function.
     *
     * @param string|null|resource|\Closure $local_file
     * @return ($local_file is null ? string : null)
     */
    public function get(string $remote_file, mixed $local_file = null, int $offset = 0, int $length = -1, ?\Closure $progressCallback = null): ?string
    {
        $this->precheck();

        $remote_file = $this->realpath($remote_file);

        $packet = Strings::packSSH2('s', $remote_file);
        $packet .= $this->version >= 5 ?
            pack('N3', 0, OpenFlag5::OPEN_EXISTING, 0) :
            pack('N2', OpenFlag::READ, 0);
        $this->send_sftp_packet(SFTPPacketType::OPEN, $packet);

        $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
        $handle = substr($response, 4);

        if (!isset($local_file)) {
            $content = '';
        } elseif (is_resource($local_file)) {
            $fp = $local_file;
        } elseif (is_string($local_file)) {
            $fp = Files::open($local_file, 'wb');
        }

        $fclose_check = isset($local_file) && (!$local_file instanceof \Closure) && !is_resource($local_file);

        $start = $offset;
        $read = 0;
        $sizes = [];
        while (true) {
            $i = 0;
            $requests = [];

            while ($i < $this->queueSize && ($length < 0 || $read < $length)) {
                $tempoffset = $start + $read;

                $packet_size = $length > 0 ? min($this->max_sftp_packet, $length - $read) : $this->max_sftp_packet;

                $requests[] = Strings::packSSH2('sN3', $handle, $tempoffset / 4294967296, $tempoffset, $packet_size);
                $sizes[$i] = $packet_size;
                $read += $packet_size;
                $i++;
            }

            if (!$i) {
                break;
            }

            try {
                $this->send_sftp_packets(SFTPPacketType::READ, $requests);
            } catch (\Exception $e) {
                if ($fclose_check) {
                    // @phpstan-ignore variable.undefined ($fclose_check is only true for a string $local_file, whose setup branch assigns $fp via Files::open, which throws on failure.)
                    fclose($fp);
                }
                throw $e;
            }

            $packets_sent = $i - 1;

            $clear_responses = false;
            while ($i > 0) {
                $i--;
                $request_id = $packets_sent - $i;

                if ($clear_responses) {
                    $this->get_sftp_packet($request_id);
                    continue;
                } else {
                    try {
                        $response = $this->get_sftp_packet($request_id);
                    } catch (SSHChannelExitSignalException $e) {
                        if (!isset($local_file)) {
                            $e->partialOutput = $content;
                        }
                        throw $e;
                    }
                }

                switch ($this->packet_type) {
                    case SFTPPacketType::DATA:
                        // SFTPv6 lets the data be followed by an end-of-file flag
                        [$temp] = Strings::unpackSSH2('s', $response);
                        $received = strlen($temp);
                        if (!$received) {
                            $error = new UnexpectedSFTPPacketException('Expected SSH_FXP_DATA to have data');
                            $clear_responses = true;
                            break;
                        }
                        $offset += $received;
                        $sizes[$request_id] -= $received;
                        if (!isset($local_file)) {
                            $content .= $temp;
                        } elseif ($local_file instanceof \Closure) {
                            $local_file($temp);
                        } else {
                            // @phpstan-ignore variable.undefined (this else requires $local_file to be a string or resource per the documented domain, both of which assign $fp in the setup above.)
                            if (fwrite($fp, $temp) !== $received) {
                                $error = new FileSystemException('Unable to write the downloaded data to the local file');
                                $clear_responses = true;
                                break;
                            }
                        }
                        if ($progressCallback !== null) {
                            $progressCallback($offset);
                        }
                        // a short reply is not the end of the file, and the replies still to come are for later offsets
                        if ($sizes[$request_id] > 0) {
                            $packet = Strings::packSSH2('sN3', $handle, $offset / 4294967296, $offset, $sizes[$request_id]);
                            try {
                                $this->send_sftp_packet(SFTPPacketType::READ, $packet, $request_id);
                            } catch (\Exception $e) {
                                if ($fclose_check) {
                                    // @phpstan-ignore variable.undefined ($fclose_check is only true for a string $local_file, whose setup branch assigns $fp via Files::open, which throws on failure.)
                                    fclose($fp);
                                }
                                throw $e;
                            }
                            $i++;
                        }
                        unset($temp);
                        break;
                    case SFTPPacketType::STATUS:
                        [$status] = Strings::unpackSSH2('N', $response);
                        if ($status != StatusCode::EOF) {
                            $error = $this->throwStatusError($response, $status);
                        }
                        $clear_responses = true; // don't break out of the loop yet, so we can read the remaining responses
                        break;
                    default:
                        if ($fclose_check) {
                            // @phpstan-ignore variable.undefined ($fclose_check is only true for a string $local_file, whose setup branch assigns $fp via Files::open, which throws on failure.)
                            fclose($fp);
                        }
                        // @phpstan-ignore if.alwaysFalse (get_sftp_packet() throws instead of returning when the channel closes, so this reconnect never runs.)
                        if ($this->channel_close) {
                            $this->partial_init = false;
                            $this->init_sftp_connection();
                            throw new ConnectionClosedException('Connection closed while downloading file');
                        } else {
                            try {
                                $type = 'SSH_FXP_' . SFTPPacketType::getConstantNameByValue($this->packet_type);
                            } catch (InvalidArgumentException) {
                                $type = '# ' . $this->packet_type;
                            }
                            throw new UnexpectedSFTPPacketException(
                                'Expected SSH_FXP_DATA or SSH_FXP_STATUS. ' .
                                "Got packet type: $type"
                            );
                        }
                }
                unset($response);
            }

            if ($clear_responses) {
                break;
            }
        }

        if ($fclose_check) {
            // @phpstan-ignore variable.undefined ($fclose_check is only true for a string $local_file, whose setup branch assigns $fp via Files::open, which throws on failure.)
            fclose($fp);

            if ($this->preserveTime && !isset($error)) {
                $stat = $this->stat($remote_file);
                touch($local_file, $stat['mtime'], $stat['atime']);
            }
        }

        $this->close_handle($handle);

        if (isset($error)) {
            throw $error;
        }

        // if $content isn't set that means a file was written to
        return $content ?? null;
    }

    /**
     * Deletes a file on the SFTP server.
     */
    public function delete(string $path, bool $recursive = true): void
    {
        $this->precheck();

        if (!strlen($path)) {
            throw new InvalidArgumentException('strlen($path) should be > 0');
        }

        $path = $this->realpath($path);

        // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-8.3
        $this->send_sftp_packet(SFTPPacketType::REMOVE, pack('Na*', strlen($path), $path));

        try {
            $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);
        } catch (FileSystemException $e) {
            if ($recursive) {
                // if you're trying to delete a directory you'll have 1x entry in getSFTPErrors() as it'll
                // first try to delete it as a file. if the file you're deleting doesn't exist you'll have
                // 2x entries - the first one being for your attempt to delete the "file" as a directory
                // and the second attempting to delete the "file" as a file
                $this->logError($this->lastErrorResponse, $e->getCode(), "OPEN $path");
            } else {
                throw $e;
            }

            $files = [];
            $this->delete_recursive($path, $files);
            $this->read_put_responses_files($files);
            return;
        }

        $this->remove_from_stat_cache($path);
    }

    /**
     * Recursively deletes directories on the SFTP server
     *
     * Minimizes directory lookups and SSH_FXP_STATUS requests for speed.
     *
     * @param list<string> $files
     */
    private function delete_recursive(string $path, array &$files): void
    {
        $this->read_put_responses_files($files);
        try {
            $entries = $this->readlist($path, true);
        } catch (FileSystemException $e) {
            $this->logError($this->lastErrorResponse, $e->getCode(), "OPENDIR $path");
            if ($e->getCode() == StatusCode::NO_SUCH_FILE) {
                return;
            }
            // it's possible that the permissions just don't allow reading. in this scenario
            // default to an empty list of files
            $entries = [];
        }

        unset($entries['.'], $entries['..']);
        foreach ($entries as $filename => $props) {
            if (!isset($props['type'])) {
                throw new UnexpectedValueException('Unable to determine resource type');
            }

            $temp = $path . '/' . $filename;
            if ($props['type'] == FileType::DIRECTORY) {
                $this->delete_recursive($temp, $files);
            } else {
                $this->send_sftp_packet(SFTPPacketType::REMOVE, Strings::packSSH2('s', $temp));
                $this->remove_from_stat_cache($temp);

                $files[] = "REMOVE $temp";
                if (count($files) >= $this->queueSize) {
                    $this->read_put_responses_files($files);
                }
            }
        }

        $this->send_sftp_packet(SFTPPacketType::RMDIR, Strings::packSSH2('s', $path));
        $this->remove_from_stat_cache($path);

        $files[] = "RMDIR $path";
        if (count($files) >= $this->queueSize) {
            $this->read_put_responses_files($files);
        }
    }

    /**
     * Checks whether a file or directory exists
     */
    public function file_exists(string $path): bool
    {
        if ($this->use_stat_cache) {
            $path = $this->realpath($path);

            $result = $this->query_stat_cache($path);

            if (isset($result)) {
                return true;
            }
        }

        try {
            $this->stat($path);
            return true;
        } catch (FileSystemException) {
            return false;
        }
    }

    /**
     * Tells whether the filename is a directory
     */
    public function is_dir(string $path): bool
    {
        try {
            return $this->get_stat_cache_prop($path, 'type') === FileType::DIRECTORY;
        } catch (FileSystemException) {
            return false;
        }
    }

    /**
     * Tells whether the filename is a regular file
     */
    public function is_file(string $path): bool
    {
        try {
            return $this->get_stat_cache_prop($path, 'type') === FileType::REGULAR;
        } catch (FileSystemException) {
            return false;
        }
    }

    /**
     * Tells whether the filename is a symbolic link
     */
    public function is_link(string $path): bool
    {
        try {
            return $this->get_lstat_cache_prop($path, 'type') === FileType::SYMLINK;
        } catch (FileSystemException) {
            return false;
        }
    }

    /**
     * Tells whether a file exists and is readable
     */
    public function is_readable(string $path): bool
    {
        $this->precheck();

        $packet = Strings::packSSH2('sNN', $this->realpath($path), OpenFlag::READ, 0);
        $this->send_sftp_packet(SFTPPacketType::OPEN, $packet);

        try {
            $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
            $handle = substr($response, 4);
            $this->close_handle($handle);
            return true;
        } catch (FileSystemException $e) {
            $this->logError($this->lastErrorResponse, $e->getCode(), "OPEN $path");
            return false;
        }
    }

    /**
     * Tells whether the filename is writable
     */
    public function is_writable(string $path): bool
    {
        $this->precheck();

        $packet = Strings::packSSH2('sNN', $this->realpath($path), OpenFlag::WRITE, 0);
        $this->send_sftp_packet(SFTPPacketType::OPEN, $packet);

        try {
            $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
            $handle = substr($response, 4);
            $this->close_handle($handle);
            return true;
        } catch (FileSystemException $e) {
            $this->logError($this->lastErrorResponse, $e->getCode(), "OPEN $path");
            return false;
        }
    }

    /**
     * Tells whether the filename is writeable
     *
     * Alias of is_writable
     */
    public function is_writeable(string $path): bool
    {
        return $this->is_writable($path);
    }

    /**
     * Gets last access time of file
     */
    public function fileatime(string $path): int|float
    {
        return $this->get_stat_cache_prop($path, 'atime');
    }

    /**
     * Gets file modification time
     */
    public function filemtime(string $path): int|float
    {
        return $this->get_stat_cache_prop($path, 'mtime');
    }

    /**
     * Gets file permissions
     */
    public function fileperms(string $path): int
    {
        return $this->get_stat_cache_prop($path, 'mode');
    }

    /**
     * Gets file owner
     */
    public function fileowner(string $path): int|string
    {
        $this->precheck();

        return $this->get_stat_cache_prop($path, $this->version > 3 ? 'owner' : 'uid');
    }

    /**
     * Gets file group
     */
    public function filegroup(string $path): int|string
    {
        $this->precheck();

        return $this->get_stat_cache_prop($path, $this->version > 3 ? 'group' : 'gid');
    }

    /**
     * Recursively go through rawlist() output to get the total filesize
     *
     * @param array<array-key, array<mixed>|\stdClass> $files
     */
    private static function recursiveFilesize(array $files): int|float
    {
        $size = 0;
        foreach ($files as $name => $file) {
            if ($name === '.' || $name === '..') {
                continue;
            }
            $size += is_array($file) ?
                self::recursiveFilesize($file) :
                $file->size;
        }
        return $size;
    }

    /**
     * Gets file size
     */
    public function filesize(string $path, bool $recursive = false): int|float
    {
        return !$recursive || $this->filetype($path) !== 'dir' ?
            $this->get_stat_cache_prop($path, 'size') :
            self::recursiveFilesize($this->rawlist($path, true));
    }

    /**
     * Gets file type
     */
    public function filetype(string $path): string
    {
        $type = $this->get_stat_cache_prop($path, 'type');

        return match ($type) {
            FileType::BLOCK_DEVICE => 'block',
            FileType::CHAR_DEVICE => 'char',
            FileType::DIRECTORY => 'dir',
            FileType::FIFO => 'fifo',
            FileType::REGULAR => 'file',
            FileType::SOCKET => 'socket',
            FileType::SYMLINK => 'link',
            FileType::SPECIAL, FileType::UNKNOWN => 'unknown',
            default => throw new UnexpectedValueException("Unable to map file type ($type) to a known type")
        };
    }

    /**
     * Return a stat property
     *
     * Uses cache if appropriate.
     */
    private function get_stat_cache_prop(string $path, string $prop): int|float|string
    {
        return $this->get_xstat_cache_prop($path, $prop, 'stat');
    }

    /**
     * Return an lstat property
     *
     * Uses cache if appropriate.
     */
    private function get_lstat_cache_prop(string $path, string $prop): int|float|string
    {
        return $this->get_xstat_cache_prop($path, $prop, 'lstat');
    }

    /**
     * Return a stat or lstat property
     *
     * Uses cache if appropriate.
     */
    private function get_xstat_cache_prop(string $path, string $prop, string $type): int|float|string
    {
        $this->precheck();

        if ($this->use_stat_cache) {
            $path = $this->realpath($path);

            $result = $this->query_stat_cache($path);

            if (is_object($result) && isset($result->{$type})) {
                return $result->{$type}[$prop];
            }
        }

        $result = $this->{$type}($path);

        if (!isset($result[$prop])) {
            throw new UnsupportedValueException("Property $prop is not available for $path");
        }

        return $result[$prop];
    }

    /**
     * Renames a file or a directory on the SFTP server.
     */
    public function rename(string $oldname, string $newname): void
    {
        $this->precheck();

        $oldname = $this->realpath($oldname);
        $newname = $this->realpath($newname);

        // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-8.3
        $packet = Strings::packSSH2('ss', $oldname, $newname);
        if ($this->version >= 5) {
            /* quoting https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-05#section-6.5 ,

               'flags' is 0 or a combination of:

                   SSH_FXP_RENAME_OVERWRITE  0x00000001
                   SSH_FXP_RENAME_ATOMIC     0x00000002
                   SSH_FXP_RENAME_NATIVE     0x00000004

               (none of these are currently supported) */
            $packet .= "\0\0\0\0";
        }
        $this->send_sftp_packet(SFTPPacketType::RENAME, $packet);
        $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);

        // don't move the stat cache entry over since this operation could very well change the
        // atime and mtime attributes
        //$this->update_stat_cache($newname, $this->query_stat_cache($oldname));
        $this->remove_from_stat_cache($oldname);
        $this->remove_from_stat_cache($newname);
    }

    /**
     * See '7.7.  Times' of draft-ietf-secsh-filexfer-13 for more info.
     *
     * @return array<string, int|float>
     */
    private static function parseTime(string $key, int $flags, string $response, int &$offset): array
    {
        $attr = [];
        [$attr[$key]] = Strings::unpackSSH2At('Q', $response, $offset);
        if ($flags & Attribute::SUBSECOND_TIMES) {
            [$attr[$key . '-nseconds']] = Strings::unpackSSH2At('N', $response, $offset);
        }
        return $attr;
    }

    /**
     * See '7.  File Attributes' of draft-ietf-secsh-filexfer-13 for more info.
     *
     * @return array{
     *     type?: int,
     *     size?: int|float,
     *     uid?: int,
     *     gid?: int,
     *     mode?: int,
     *     atime?: int|float,
     *     atime-nseconds?: int,
     *     createtime?: int|float,
     *     createtime-nseconds?: int,
     *     mtime?: int|float,
     *     mtime-nseconds?: int,
     *     owner?: string,
     *     group?: string,
     *     allocation-size?: int|float,
     *     mime-type?: string,
     *     link-count?: int,
     *     untranslated-name?: string,
     *     ctime?: int|float,
     *     ctime-nseconds?: int,
     *     ...
     * }
     */
    protected static function parseAttributes(int $version, string &$response): array
    {
        $offset = 0;
        try {
            return self::parseAttributesAt($version, $response, $offset);
        } finally {
            $response = substr($response, $offset);
        }
    }

    /**
     * Parse Attributes from an offset
     *
     * $response is left as it is and $offset is moved past the attributes.
     *
     * @return array<string, int|float|string>
     */
    private static function parseAttributesAt(int $version, string $response, int &$offset): array
    {
        $attr = [];

        if ($version >= 4) {
            [$flags, $attr['type']] = Strings::unpackSSH2At('NC', $response, $offset);
        } else {
            [$flags] = Strings::unpackSSH2At('N', $response, $offset);
        }

        foreach (Attribute::getConstants() as $key) {
            switch ($flags & $key) {
                case Attribute::UIDGID:
                    if ($version > 3) {
                        continue 2;
                    }
                    break;
                case Attribute::CREATETIME:
                case Attribute::MODIFYTIME:
                case Attribute::ACL:
                case Attribute::OWNERGROUP:
                case Attribute::SUBSECOND_TIMES:
                    if ($version < 4) {
                        continue 2;
                    }
                    break;
                case Attribute::BITS:
                    if ($version < 5) {
                        continue 2;
                    }
                    break;
                case Attribute::ALLOCATION_SIZE:
                case Attribute::TEXT_HINT:
                case Attribute::MIME_TYPE:
                case Attribute::LINK_COUNT:
                case Attribute::UNTRANSLATED_NAME:
                case Attribute::CTIME:
                    if ($version < 6) {
                        continue 2;
                    }
            }
            switch ($flags & $key) {
                case Attribute::SIZE: // 0x00000001
                    // The size attribute is defined as an unsigned 64-bit integer.
                    // The following will use floats on 32-bit platforms, if necessary.
                    // As can be seen in the BigInteger class, floats are generally
                    // IEEE 754 binary64 "double precision" on such platforms and
                    // as such can represent integers of at least 2^50 without loss
                    // of precision. Interpreted in filesize, 2^50 bytes = 1024 TiB.
                    [$attr['size']] = Strings::unpackSSH2At('Q', $response, $offset);
                    break;
                case Attribute::UIDGID: // 0x00000002 (SFTPv3 only)
                    [$attr['uid'], $attr['gid']] = Strings::unpackSSH2At('NN', $response, $offset);
                    break;
                case Attribute::PERMISSIONS: // 0x00000004
                    [$attr['mode']] = Strings::unpackSSH2At('N', $response, $offset);
                    $fileType = self::parseMode($attr['mode']);
                    if ($version < 4 && isset($fileType)) {
                        $attr += ['type' => $fileType];
                    }
                    break;
                case Attribute::ACCESSTIME: // 0x00000008
                    if ($version >= 4) {
                        $attr += self::parseTime('atime', $flags, $response, $offset);
                        break;
                    }
                    [$attr['atime'], $attr['mtime']] = Strings::unpackSSH2At('NN', $response, $offset);
                    break;
                case Attribute::CREATETIME: // 0x00000010 (SFTPv4+)
                    $attr += self::parseTime('createtime', $flags, $response, $offset);
                    break;
                case Attribute::MODIFYTIME: // 0x00000020
                    $attr += self::parseTime('mtime', $flags, $response, $offset);
                    break;
                case Attribute::ACL: // 0x00000040
                    // access control list
                    // see https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-04#section-5.7
                    // currently unsupported
                    /*
                    [$count] = Strings::unpackSSH2('N', $response);
                    for ($i = 0; $i < $count; $i++) {
                        [$type, $flag, $mask, $who] = Strings::unpackSSH2('N3s', $result);
                    }
                    */
                    break;
                case Attribute::OWNERGROUP: // 0x00000080
                    [$attr['owner'], $attr['group']] = Strings::unpackSSH2At('ss', $response, $offset);
                    break;
                case Attribute::SUBSECOND_TIMES: // 0x00000100
                    break;
                case Attribute::BITS: // 0x00000200 (SFTPv5+)
                    // see https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-05#section-5.8
                    // currently unsupported
                    // tells if you file is:
                    // readonly, system, hidden, case insensitive, archive, encrypted, compressed, sparse
                    // append only, immutable, sync
                    /*
                    [$attrib_bits, $attrib_bits_valid] = Strings::unpackSSH2('N2', $response);
                    */
                    // if we were actually gonna implement the above it ought to be
                    // $attr['attrib-bits'] and $attr['attrib-bits-valid']
                    // eg. - instead of _
                    break;
                case Attribute::ALLOCATION_SIZE: // 0x00000400 (SFTPv6+)
                    // see https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-13#section-7.4
                    // represents the number of bytes that the file consumes on the disk. will
                    // usually be larger than the 'size' field
                    [$attr['allocation-size']] = Strings::unpackSSH2At('Q', $response, $offset);
                    break;
                case Attribute::TEXT_HINT: // 0x00000800
                    // https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-13#section-7.10
                    // currently unsupported
                    // tells if file is "known text", "guessed text", "known binary", "guessed binary"
                    /*
                    [$text_hint] = Strings::unpackSSH2('C', $response);
                    */
                    // the above should be $attr['text-hint']
                    break;
                case Attribute::MIME_TYPE: // 0x00001000
                    // see https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-13#section-7.11
                    [$attr['mime-type']] = Strings::unpackSSH2At('s', $response, $offset);
                    break;
                case Attribute::LINK_COUNT: // 0x00002000
                    // see https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-13#section-7.12
                    [$attr['link-count']] = Strings::unpackSSH2At('N', $response, $offset);
                    break;
                case Attribute::UNTRANSLATED_NAME: // 0x00004000
                    // see https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-13#section-7.13
                    [$attr['untranslated-name']] = Strings::unpackSSH2At('s', $response, $offset);
                    break;
                case Attribute::CTIME:  // 0x00008000
                    // 'ctime' contains the last time the file attributes were changed.  The
                    // exact meaning of this field depends on the server.
                    $attr += self::parseTime('ctime', $flags, $response, $offset);
                    break;
                case Attribute::EXTENDED: // 0x80000000
                    [$count] = Strings::unpackSSH2At('N', $response, $offset);
                    for ($i = 0; $i < $count; $i++) {
                        [$key, $value] = Strings::unpackSSH2At('ss', $response, $offset);
                        $attr[$key] = $value;
                    }
            }
        }
        return $attr;
    }

    /**
     * Attempt to identify the file type
     *
     * Quoting the SFTP RFC, "Implementations MUST NOT send bits that are not defined" but they seem to anyway
     */
    private static function parseMode(int $mode): ?int
    {
        // values come from http://lxr.free-electrons.com/source/include/uapi/linux/stat.h#L12
        // see, also, http://linux.die.net/man/2/stat
        return match ($mode & 0o170000) {// ie. 1111 0000 0000 0000
            0 => null, // no file type specified - figure out the file type using alternative means
            0o040000 => FileType::DIRECTORY,
            0o100000 => FileType::REGULAR,
            0o120000 => FileType::SYMLINK,
            // new types introduced in SFTPv5+
            // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-05#section-5.2
            0o010000 => FileType::FIFO, // named pipe (fifo)
            0o020000 => FileType::CHAR_DEVICE, // character special
            0o060000 => FileType::BLOCK_DEVICE, // block special
            0o140000 => FileType::SOCKET, // socket
            // "SPECIAL should be used for files that are of
            //  a known type which cannot be expressed in the protocol"
            0o160000 => FileType::SPECIAL, // whiteout
            default => FileType::UNKNOWN
        };
    }

    /**
     * SFTPv3 doesn't provide any easy way of identifying a file type.  You could try to open
     * a file as a directory and see if an error is returned or you could try to parse the
     * SFTPv3-specific longname field of the SSH_FXP_NAME packet.  That's what this function does.
     * The result is returned using the
     * {@link http://tools.ietf.org/html/draft-ietf-secsh-filexfer-04#section-5.2 SFTPv4 type constants}.
     *
     * If the longname is in an unrecognized format bool(false) is returned.
     */
    private static function parseLongname(string $longname): ?int
    {
        // http://en.wikipedia.org/wiki/Unix_file_types
        // http://en.wikipedia.org/wiki/Filesystem_permissions#Notation_of_traditional_Unix_permissions
        if (preg_match('#^[^/]([r-][w-][xstST-]){3}#', $longname)) {
            return match ($longname[0]) {
                '-' => FileType::REGULAR,
                'd' => FileType::DIRECTORY,
                'l' => FileType::SYMLINK,
                default => FileType::SPECIAL
            };
        }

        return null;
    }

    /**
     * See '6. General Packet Format' of draft-ietf-secsh-filexfer-13 for more info.
     *
     * @see self::_get_sftp_packet()
     * @see self::send_channel_packet()
     */
    private function send_sftp_packet(int $type, #[\SensitiveParameter] string $data, int $request_id = 1): void
    {
        $this->send_sftp_packets($type, [$request_id => $data]);
    }

    /**
     * Sends several SFTP packets of the same type in as few SSH packets as possible
     *
     * @param array<int, string> $requests The data of each packet, by request id
     */
    private function send_sftp_packets(int $type, #[\SensitiveParameter] array $requests): void
    {
        // in SSH2.php the timeout is cumulative per function call. eg. exec() will
        // timeout after 10s. but for SFTP.php it's cumulative per packet
        $this->curTimeout = $this->timeout ?: false;
        $this->is_timeout = false;

        $packets = '';
        foreach ($requests as $request_id => $data) {
            $packets .= $this->use_request_id ?
                pack('NCNa*', strlen($data) + 5, $type, $request_id, $data) :
                pack('NCa*', strlen($data) + 1, $type, $data);
        }

        $start = hrtime(true);
        $this->send_channel_packet(self::CHANNEL, $packets);
        $stop = hrtime(true);
        $this->pending_replies += count($requests);
        foreach ($requests as $data) {
            $this->log_sftp_packet('->', $type, $data, ($stop - $start) / 1e9);
        }
    }

    /**
     * Resets the SFTP channel for re-use
     */
    private function reset_sftp(): void
    {
        $this->use_request_id = false;
        $this->pwd = false;
        $this->requestBuffer = [];
        $this->packet_buffer = '';
        $this->pending_replies = 0;
        $this->partial_init = false;
    }

    /**
     * Resets a connection for re-use
     */
    protected function reset_connection(): void
    {
        parent::reset_connection();
        $this->reset_sftp();
    }

    /**
     * Receives SFTP Packets
     *
     * See '6. General Packet Format' of draft-ietf-secsh-filexfer-13 for more info.
     *
     * Incidentally, the number of SSH_MSG_CHANNEL_DATA messages has no bearing on the number of SFTP packets present.
     * There can be one SSH_MSG_CHANNEL_DATA messages containing two SFTP packets or there can be two SSH_MSG_CHANNEL_DATA
     * messages containing one SFTP packet.
     *
     * By the time this function is called the channel_status is SSH2MessageType::CHANNEL_DATA.
     *
     * @see    self::_send_sftp_packet()
     */
    private function get_sftp_packet(?int $request_id = null): string
    {
        $this->channel_close = false;

        if (isset($request_id) && isset($this->requestBuffer[$request_id])) {
            $this->packet_type = $this->requestBuffer[$request_id]['packet_type'];
            $temp = $this->requestBuffer[$request_id]['packet'];
            unset($this->requestBuffer[$request_id]);
            return $temp;
        }

        // in SSH2.php the timeout is cumulative per function call. eg. exec() will
        // timeout after 10s. but for SFTP.php it's cumulative per packet
        $this->curTimeout = $this->timeout ?: false;
        $this->is_timeout = false;

        $start = hrtime(true);

        // SFTP packet length, and the packet type, which decides how long the packet may be
        while (strlen($this->packet_buffer) < 5) {
            $temp = $this->get_channel_packet(self::CHANNEL, true);
            if ($temp === true) {
                if (!isset($this->channel_status[self::CHANNEL]) || $this->channel_status[self::CHANNEL] === SSH2MessageType::CHANNEL_CLOSE) {
                    $this->channel_close = true;
                    // the next channel starts SFTP from the beginning, with an SSH_FXP_INIT that has no request id
                    $this->reset_sftp();
                }
                $this->packet_type = -1;
                if ($this->isTimeout()) {
                    throw new TimeoutException('Timed out waiting for SFTP packet response');
                }
                throw new UnexpectedSFTPPacketException('Error reading next SFTP packet');
            }
            $this->packet_buffer .= $temp;
        }
        // what's been read of a packet stays in the buffer until all of it has been, so if reading it times out, the
        // next call finishes reading it instead of taking the rest of it as the start of another packet
        ['length' => $length] = unpack('Nlength', substr($this->packet_buffer, 0, 4));

        if ($this->use_request_id && $length < 5) {
            $this->packet_type = -1;
            $this->packet_buffer = '';
            $this->pending_replies--;
            throw new UnexpectedValueException('Packet is too small');
        }

        $tempLength = $length;
        $tempLength -= strlen($this->packet_buffer) - 4;

        // 256 * 1024 is what SFTP_MAX_MSG_LENGTH is set to in OpenSSH's sftp-common.h and 16 * 1024 * 1024 is what
        // SFTP_READDIR_MAXLEN is set to in libssh2
        $max_length = ord($this->packet_buffer[4]) === SFTPPacketType::NAME ? 16 * 1024 * 1024 : 256 * 1024;
        if (!$this->allow_arbitrary_length_packets && $length > $max_length) {
            // the rest of the packet can't be skipped without reading it
            $this->disconnect_helper(DisconnectReason::PROTOCOL_ERROR);
            throw new UnexpectedValueException('Invalid Size');
        }

        // SFTP packet type and data payload
        while ($tempLength > 0) {
            $temp = $this->get_channel_packet(self::CHANNEL, true);
            if ($temp === true) {
                if (!isset($this->channel_status[self::CHANNEL]) || $this->channel_status[self::CHANNEL] === SSH2MessageType::CHANNEL_CLOSE) {
                    $this->channel_close = true;
                    $this->reset_sftp();
                }
                $this->packet_type = -1;
                if ($this->isTimeout()) {
                    throw new TimeoutException('Timed out waiting for SFTP packet response');
                }
                throw new UnexpectedSFTPPacketException('Error reading next SFTP packet');
            }
            $this->packet_buffer .= $temp;
            $tempLength -= strlen($temp);
        }

        $stop = hrtime(true);

        Strings::shift($this->packet_buffer, 4);
        $this->pending_replies--;

        $this->packet_type = ord(Strings::shift($this->packet_buffer));

        if ($this->use_request_id) {
            ['packet_id' => $packet_id] = unpack('Npacket_id', Strings::shift($this->packet_buffer, 4)); // remove the request id
            $length -= 5; // account for the request id and the packet type
        } else {
            $length -= 1; // account for the packet type
        }

        $packet = Strings::shift($this->packet_buffer, $length);

        $this->log_sftp_packet('<-', $this->packet_type, $packet, ($stop - $start) / 1e9);

        if (isset($request_id) && $this->use_request_id && $packet_id != $request_id) {
            // only replies to requests that are still outstanding can arrive before the one that's being waited for
            if ($this->pending_replies <= 0) {
                $this->requestBuffer = [];
                throw new UnexpectedSFTPPacketException('Unexpected SFTP request id');
            }
            $this->requestBuffer[$packet_id] = [
                'packet_type' => $this->packet_type,
                'packet' => $packet,
            ];
            return $this->get_sftp_packet($request_id);
        }

        return $packet;
    }

    private function log_sftp_packet(string $direction, int $type, #[\SensitiveParameter] string $data, int|float $elapsed): void
    {
        if (!defined('NET_SFTP_LOGGING') && $this->packet_logger === null) {
            return;
        }

        $elapsed = round($elapsed, 4);
        $message = "$direction SSH_FXP_" . (SFTPPacketType::findConstantNameByValue($type) ?? "UNKNOWN ($type)");

        if (defined('NET_SFTP_LOGGING')) {
            $this->append_log("$message ({$elapsed}s)", $data);
        }
        $this->packet_logger?->debug($message, ['size' => strlen($data), 'elapsed' => $elapsed]);
    }

    /**
     * Logs data packets
     *
     * Makes sure that only the last 1MB worth of packets will be logged
     */
    private function append_log(string $message_number, string $message): void
    {
        if (!defined('NET_SFTP_LOGGING')) {
            throw new InvalidModeException('Logging is not enabled');
        }
        $this->append_log_helper(
            NET_SFTP_LOGGING,
            $message_number,
            $message,
            $this->packet_type_log,
            $this->packet_log,
            $this->log_size,
            $this->realtime_log_file,
            $this->realtime_log_wrap,
            $this->realtime_log_size
        );
    }

    /**
     * Returns a log of the packets that have been sent and received.
     *
     * Returns a string if PacketType::LOGGING == self::LOG_COMPLEX, an array if PacketType::LOGGING == self::LOG_SIMPLE and false if !defined('NET_SFTP_LOGGING')
     *
     * @return list<string>|string|null
     */
    public function getSFTPLog(): array|string|null
    {
        if (!defined('NET_SFTP_LOGGING')) {
            return null;
        }

        return match (NET_SFTP_LOGGING) {
            self::LOG_COMPLEX => $this->format_log($this->packet_log, $this->packet_type_log),
            default => $this->packet_type_log
        };
    }

    /**
     * Returns all errors on the SFTP layer and resets internal error array
     *
     * @return list<string>
     */
    public function getErrors(): array
    {
        $copy = $this->sftp_errors;
        $this->sftp_errors = [];
        return $copy;
    }

    /**
     * Get supported SFTP versions
     *
     * @return array{version: int, extensions?: string}
     */
    public function getSupportedVersions(): array
    {
        if (!($this->bitmap & SSH2::MASK_LOGIN)) {
            throw new InvalidStateException("Function should not be called before you've logged in");
        }

        if (!$this->partial_init) {
            $this->partial_init_sftp_connection();
        }

        $temp = ['version' => $this->defaultVersion];
        if (isset($this->extensions['versions'])) {
            $temp['extensions'] = $this->extensions['versions'];
        }
        return $temp;
    }

    /**
     * Get supported SFTP extensions
     *
     * @return array<array-key, string>
     */
    public function getSupportedExtensions(): array
    {
        if (!($this->bitmap & SSH2::MASK_LOGIN)) {
            throw new InvalidStateException("Function should not be called before you've logged in");
        }

        if (!$this->partial_init) {
            $this->partial_init_sftp_connection();
        }

        return $this->extensions;
    }

    /**
     * Get supported SFTP versions
     */
    public function getNegotiatedVersion(): int
    {
        $this->precheck();

        return $this->version;
    }

    /**
     * If you're preferred version isn't supported then the highest supported
     * version of SFTP will be utilized. Set to null or false or int(0) to
     * unset the preferred version
     */
    public function setPreferredVersion(int $version): void
    {
        $this->preferredVersion = $version;
    }

    /**
     * Disconnect
     *
     * @return false
     */
    protected function disconnect_helper(int $reason): bool
    {
        $this->pwd = false;
        return parent::disconnect_helper($reason);
    }

    public function enableDatePreservation(): void
    {
        $this->preserveTime = true;
    }

    public function disableDatePreservation(): void
    {
        $this->preserveTime = false;
    }

    /**
     * This method (currently) only works if the copy-data extension is available
     */
    public function copy(string $oldname, string $newname): void
    {
        $this->precheck();

        $oldname = $this->realpath($oldname);
        $newname = $this->realpath($newname);

        if (!isset($this->extensions['copy-data']) || $this->extensions['copy-data'] !== '1') {
            throw new ServiceUnavailableException(
                "Extension 'copy-data' is not supported by the server. " .
                "Call getSupportedVersions() to see a list of supported extension"
            );
        }

        $size = $this->filesize($oldname);

        $packet = Strings::packSSH2('s', $oldname);
        $packet .= $this->version >= 5 ?
            pack('N3', 0, OpenFlag5::OPEN_EXISTING, 0) :
            pack('N2', OpenFlag::READ, 0);
        $this->send_sftp_packet(SFTPPacketType::OPEN, $packet);
        $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
        $oldhandle = substr($response, 4);

        $flags = $this->version >= 5 ?
            OpenFlag5::OPEN_OR_CREATE :
            OpenFlag::WRITE | OpenFlag::CREATE;

        $packet = Strings::packSSH2('s', $newname);
        $packet .= $this->version >= 5 ?
            pack('N3', 0, $flags, 0) :
            pack('N2', $flags, 0);
        $this->send_sftp_packet(SFTPPacketType::OPEN, $packet);

        $response = $this->get_sftp_packet_or_error([SFTPPacketType::HANDLE, SFTPPacketType::STATUS]);
        $newhandle = substr($response, 4);

        $packet = Strings::packSSH2('ssQQsQ', 'copy-data', $oldhandle, 0, $size, $newhandle, 0);
        $this->send_sftp_packet(SFTPPacketType::EXTENDED, $packet);

        try {
            $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);
        } catch (FileSystemException $e) {
            throw $e;
        } finally {
            $this->close_handle($oldhandle);
            $this->close_handle($newhandle);
        }
    }

    /**
     * Where rename() fails "if there already exists a file with the name specified by newpath"
     * (draft-ietf-secsh-filexfer-02#section-6.5), posix_rename() overwrites the existing file in an atomic fashion.
     * ie. "there is no observable instant in time where the name does not refer to either the old or the new file"
     * (draft-ietf-secsh-filexfer-13#page-39).
     */
    public function posix_rename(string $oldname, string $newname): void
    {
        $this->precheck();

        $oldname = $this->realpath($oldname);
        $newname = $this->realpath($newname);

        if ($this->version >= 5) {
            $packet = Strings::packSSH2('ssN', $oldname, $newname, 2); // 2 = SSH_FXP_RENAME_ATOMIC
            $this->send_sftp_packet(SFTPPacketType::RENAME, $packet);
        } elseif (isset($this->extensions['posix-rename@openssh.com']) && $this->extensions['posix-rename@openssh.com'] === '1') {
            $packet = Strings::packSSH2('sss', 'posix-rename@openssh.com', $oldname, $newname);
            $this->send_sftp_packet(SFTPPacketType::EXTENDED, $packet);
        } else {
            throw new ServiceUnavailableException(
                "Extension 'posix-rename@openssh.com' is not supported by the server. " .
                "Call getSupportedVersions() to see a list of supported extension"
            );
        }

        $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);

        // don't move the stat cache entry over since this operation could very well change the
        // atime and mtime attributes
        //$this->update_stat_cache($newname, $this->query_stat_cache($oldname));
        $this->remove_from_stat_cache($oldname);
        $this->remove_from_stat_cache($newname);
    }

    /**
     * Returns general information about a file system.
     *
     * The function statvfs() returns information about a mounted filesystem.
     * @see https://man7.org/linux/man-pages/man3/statvfs.3.html
     *
     * @return array{
     *     bsize:   int|float,
     *     frsize:  int|float,
     *     blocks:  int|float,
     *     bfree:   int|float,
     *     bavail:  int|float,
     *     files:   int|float,
     *     ffree:   int|float,
     *     favail:  int|float,
     *     fsid:    int|float,
     *     flag:    int|float,
     *     namemax: int|float
     * }
     */
    public function statvfs(string $path): array
    {
        $this->precheck();

        if (!isset($this->extensions['statvfs@openssh.com']) || $this->extensions['statvfs@openssh.com'] !== '2') {
            throw new ServiceUnavailableException(
                "Extension 'statvfs@openssh.com' is not supported by the server. " .
                "Call getSupportedVersions() to see a list of supported extension"
            );
        }

        $realpath = $this->realpath($path);

        $packet = Strings::packSSH2('ss', 'statvfs@openssh.com', $realpath);
        $this->send_sftp_packet(SFTPPacketType::EXTENDED, $packet);

        $response = $this->get_sftp_packet_or_error([SFTPPacketType::EXTENDED_REPLY]);

        /**
         * These requests return a SSH_FXP_STATUS reply on failure. On success they
         * return the following SSH_FXP_EXTENDED_REPLY reply:
         *
         * uint32        id
         * uint64        f_bsize     file system block size
         * uint64        f_frsize     fundamental fs block size
         * uint64        f_blocks     number of blocks (unit f_frsize)
         * uint64        f_bfree      free blocks in file system
         * uint64        f_bavail     free blocks for non-root
         * uint64        f_files      total file inodes
         * uint64        f_ffree      free file inodes
         * uint64        f_favail     free file inodes for to non-root
         * uint64        f_fsid       file system id
         * uint64        f_flag       bit mask of f_flag values
         * uint64        f_namemax    maximum filename length
         */

        /** @var list<int|float> $v */
        $v = Strings::unpackSSH2('QQQQQQQQQQQ', $response);
        return [
            'bsize'   => $v[0],
            'frsize'  => $v[1],
            'blocks'  => $v[2],
            'bfree'   => $v[3],
            'bavail'  => $v[4],
            'files'   => $v[5],
            'ffree'   => $v[6],
            'favail'  => $v[7],
            'fsid'    => $v[8],
            'flag'    => $v[9],
            'namemax' => $v[10],
        ];
    }

    public function hardlink(string $oldpath, string $newpath): void
    {
        $this->precheck();

        if (!isset($this->extensions['hardlink@openssh.com']) || $this->extensions['hardlink@openssh.com'] !== '1') {
            throw new ServiceUnavailableException(
                "Extension 'hardlink@openssh.com' is not supported by the server. " .
                "Call getSupportedVersions() to see a list of supported extension"
            );
        }

        $oldpath = $this->realpath($oldpath);
        $newpath = $this->realpath($newpath);

        $packet = Strings::packSSH2('sss', 'hardlink@openssh.com', $oldpath, $newpath);
        $this->send_sftp_packet(SFTPPacketType::EXTENDED, $packet);
        $this->get_sftp_packet_or_error([SFTPPacketType::STATUS], StatusCode::OK);

        // this operation will change the ctime and link-count attributes
        // which could be cached depending on sftp version
        $this->remove_from_stat_cache($oldpath);
        // hardlink creation should fail if $newpath exists;
        // removing it from the cache anyway, just to be sure
        $this->remove_from_stat_cache($newpath);
    }

    /**
     * @param int[] $packet_types
     */
    private function get_sftp_packet_or_error(array $packet_types, ?int $expectedStatus = null): string
    {
        $packet = $this->get_sftp_packet();
        if (count($packet_types) > 0 && !in_array($this->packet_type, $packet_types)) {
            if ($this->is_timeout) {
                throw new TimeoutException('SFTP packet timed out');
            }
            $expected = [];
            foreach ($packet_types as $packet_type) {
                $expected[] = 'SSH_FXP_' . SFTPPacketType::getConstantNameByValue($packet_type);
            }
            $expected = implode(' or ', $expected);
            try {
                $type = 'SSH_FXP_' . SFTPPacketType::getConstantNameByValue($this->packet_type);
            } catch (InvalidArgumentException) {
                $type = '# ' . $this->packet_type;
            }
            throw new UnexpectedSFTPPacketException("Expected $expected. Got packet type: $type");
        }
        if ($this->packet_type === SFTPPacketType::STATUS) {
            if (is_null($expectedStatus)) {
                throw $this->throwStatusError($packet);
            }
            /**
             * @var int $status
             */
            [$status] = Strings::unpackSSH2('N', $packet);
            if ($status != $expectedStatus) {
                throw $this->throwStatusError($packet, $status);
            }
        }
        return $packet;
    }
}
