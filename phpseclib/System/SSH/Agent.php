<?php

/**
 * Pure-PHP ssh-agent client.
 *
 * {@internal See http://api.libssh.org/rfc/PROTOCOL.agent}
 *
 * PHP version 8.1+
 *
 * Here are some examples of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $agent = new \phpseclib4\System\SSH\Agent();
 *
 *    $ssh = new \phpseclib4\Net\SSH2('www.domain.tld');
 *    if (!$ssh->login('username', $agent)) {
 *        exit('Login Failed');
 *    }
 *
 *    echo $ssh->exec('pwd');
 *    echo $ssh->exec('ls -la');
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2014-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\System\SSH;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\{AsymmetricKey, PublicKey};
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\Exception\{
    BadConfigurationException,
    BadMethodCallException,
    ConnectionClosedException,
    ServiceUnavailableException,
    UnexpectedValueException
};
use phpseclib4\Net\SSH2;
use phpseclib4\System\SSH\Agent\Identity;
use phpseclib4\System\SSH\Common\Traits\ReadBytes;

use function base64_encode;
use function current;
use function fopen;
use function fsockopen;
use function fwrite;
use function in_array;
use function ord;
use function pack;
use function str_contains;
use function str_starts_with;
use function stream_get_transports;
use function strlen;
use function substr;
use function unpack;

/**
 * Pure-PHP ssh-agent client identity factory
 *
 * requestIdentities() method pumps out Identity objects
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class Agent
{
    use ReadBytes;

    // Message numbers

    // to request SSH1 keys you have to use SSH_AGENTC_REQUEST_RSA_IDENTITIES (1)
    public const SSH_AGENTC_REQUEST_IDENTITIES = 11;
    // this is the SSH2 response; the SSH1 response is SSH_AGENT_RSA_IDENTITIES_ANSWER (2).
    public const SSH_AGENT_IDENTITIES_ANSWER = 12;
    // the SSH1 request is SSH_AGENTC_RSA_CHALLENGE (3)
    public const SSH_AGENTC_SIGN_REQUEST = 13;
    // the SSH1 response is SSH_AGENT_RSA_RESPONSE (4)
    public const SSH_AGENT_SIGN_RESPONSE = 14;
    public const SSH_AGENT_FAILURE = 5;

    /**
     * Socket Resource
     *
     * @var resource
     */
    private $fsock;

    /**
     * Should agent forwarding be requested the next time a channel is opened?
     *
     * Whether or not agent forwarding is actually active is tracked by SSH2, per connection
     */
    private bool $forwarding_requested = false;

    /**
     * Buffer for accumulating forwarded authentication
     * agent data arriving on SSH data channel destined
     * for agent unix socket
     */
    private string $socket_buffer = '';

    public function __construct(?string $address = null)
    {
        $address ??=
                   $_SERVER['SSH_AUTH_SOCK'] ??
                   $_ENV['SSH_AUTH_SOCK'] ??
                   throw new BadConfigurationException('SSH_AUTH_SOCK not found');

        if (in_array('unix', stream_get_transports())) {
            $this->fsock = fsockopen('unix://' . $address, 0, $errno, $errstr);
            if (!$this->fsock) {
                throw new ServiceUnavailableException("Unable to connect to ssh-agent (Error $errno: $errstr)");
            }
        } else {
            if (!str_starts_with($address, '\\\\.\\pipe\\') || str_contains(substr($address, 9), '\\')) {
                throw new UnexpectedValueException('Address is not formatted as a named pipe should be');
            }

            $this->fsock = fopen($address, 'r+b');
            if (!$this->fsock) {
                throw new ServiceUnavailableException('Unable to open address');
            }
        }
    }

    /**
     * Prevents serialization
     *
     * The connection can't be serialized so a serialized Agent would be of no use. Unserializing one could also make
     * it a link in an object injection (POP) chain
     *
     * @return array<mixed>
     */
    public function __serialize(): array
    {
        throw new BadMethodCallException('Agent objects cannot be serialized');
    }

    /**
     * Prevents unserialization
     *
     * @param array<mixed> $data
     */
    public function __unserialize(array $data): void
    {
        throw new BadMethodCallException('Agent objects cannot be unserialized');
    }

    /**
     * See "2.5.2 Requesting a list of protocol 2 keys"
     * Returns an array containing zero or more Identity objects
     *
     * @return list<Identity>
     */
    public function requestIdentities(): array
    {
        $packet = pack('NC', 1, self::SSH_AGENTC_REQUEST_IDENTITIES);
        if (strlen($packet) != fwrite($this->fsock, $packet)) {
            throw new ConnectionClosedException('Connection closed while requesting identities');
        }

        $length = current(unpack('N', $this->readBytes(4)));
        $packet = $this->readBytes($length);

        [$type, $keyCount] = Strings::unpackSSH2('CN', $packet);
        if ($type != self::SSH_AGENT_IDENTITIES_ANSWER) {
            throw new UnexpectedValueException('Unable to request identities');
        }

        $identities = [];
        for ($i = 0; $i < $keyCount; $i++) {
            [$key_blob, $comment] = Strings::unpackSSH2('ss', $packet);
            $temp = $key_blob;
            [$key_type] = Strings::unpackSSH2('s', $temp);
            switch ($key_type) {
                case 'ssh-rsa':
                case 'ssh-dss':
                case 'ssh-ed25519':
                case 'ecdsa-sha2-nistp256':
                case 'ecdsa-sha2-nistp384':
                case 'ecdsa-sha2-nistp521':
                    $key = PublicKeyLoader::loadPublicKey($key_type . ' ' . base64_encode($key_blob));
            }
            // resources are passed by reference by default
            if (isset($key)) {
                $identity = (new Identity($this->fsock))
                    ->withPublicKey($key)
                    ->withPublicKeyBlob($key_blob)
                    ->withComment($comment);
                $identities[] = $identity;
                unset($key);
            }
        }

        return $identities;
    }

    /**
     * Returns the SSH Agent identity matching a given public key or null if no identity is found
     */
    public function findIdentityByPublicKey(PublicKey&AsymmetricKey $key): ?Identity
    {
        $identities = $this->requestIdentities();
        $key = $key->toString('PKCS8');
        foreach ($identities as $identity) {
            if ($identity->getPublicKey()->toString('PKCS8') == $key) {
                return $identity;
            }
        }

        return null;
    }

    /**
     * Signal that agent forwarding should
     * be requested when a channel is opened
     */
    public function startSSHForwarding(): void
    {
        $this->forwarding_requested = true;
    }

    /**
     * Request agent forwarding of remote server
     */
    private function request_forwarding(SSH2 $ssh): bool
    {
        if (!$ssh->requestAgentForwarding()) {
            return false;
        }

        $this->forwarding_requested = false;

        return true;
    }

    /**
     * On successful channel open
     *
     * This method is called upon successful channel
     * open to give the SSH Agent an opportunity
     * to take further action. i.e. request agent forwarding
     */
    public function registerChannelOpen(SSH2 $ssh): void
    {
        if ($this->forwarding_requested) {
            $this->request_forwarding($ssh);
        }
    }

    /**
     * Forward data to SSH Agent and return data reply
     */
    public function forwardData(#[\SensitiveParameter] string $data): ?string
    {
        // the server decides how agent messages are split up into SSH_MSG_CHANNEL_DATA packets. a packet can hold part of
        // a message (even less than its length), the end of one message and the start of another or several messages
        $this->socket_buffer .= $data;

        $response = '';
        while (strlen($this->socket_buffer) >= 4) {
            $agent_data_bytes = current(unpack('N', substr($this->socket_buffer, 0, 4)));
            // 256 * 1024 is what AGENT_MAX_LEN is set to in OpenSSH's ssh-agent.c, per
            // https://github.com/openssh/openssh-portable/blob/V_9_9_P1/ssh-agent.c#L99
            if ($agent_data_bytes < 1 || $agent_data_bytes > 256 * 1024) {
                $this->socket_buffer = '';
                return $response . pack('NC', 1, self::SSH_AGENT_FAILURE);
            }
            if (strlen($this->socket_buffer) < $agent_data_bytes + 4) {
                break;
            }
            $message = substr($this->socket_buffer, 0, $agent_data_bytes + 4);
            $this->socket_buffer = substr($this->socket_buffer, $agent_data_bytes + 4);

            // the server can list keys and get signatures but key management (adding and removing keys, locking the
            // agent, etc) can only be done locally. that includes extensions. session-bind@openssh.com is how the agent
            // finds out that it's being used through forwarding and that has to come from the client. if the server could send it
            // then it could get around the restrictions put on a key by ssh-add -h
            if (!in_array(ord($message[4]), [self::SSH_AGENTC_REQUEST_IDENTITIES, self::SSH_AGENTC_SIGN_REQUEST], true)) {
                $response .= pack('NC', 1, self::SSH_AGENT_FAILURE);
                continue;
            }

            if (strlen($message) != fwrite($this->fsock, $message)) {
                throw new ConnectionClosedException('Connection closed attempting to forward data to SSH agent');
            }

            $agent_reply_bytes = current(unpack('N', $this->readBytes(4)));

            $agent_reply_data = $this->readBytes($agent_reply_bytes);

            $response .= pack('Na*', $agent_reply_bytes, $agent_reply_data);
        }

        return strlen($response) ? $response : null;
    }
}
