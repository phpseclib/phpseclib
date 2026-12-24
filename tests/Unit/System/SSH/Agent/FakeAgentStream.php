<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\System\SSH\Agent;

use UnexpectedValueException;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\PrivateKey;
use phpseclib4\Crypt\{DSA, EC, RSA};
use phpseclib4\System\SSH\Agent;
use phpseclib4\System\SSH\Agent\Identity;

use function strlen;
use function substr;
use function unpack;

/**
 * A stand-in for ssh-agent that answers SSH_AGENTC_SIGN_REQUEST with the key in $key
 */
class FakeAgentStream
{
    public static PrivateKey $key;

    /** @var resource */
    public $context;

    private string $request = '';
    private string $response = '';

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        return true;
    }

    public function stream_write(string $data): int
    {
        $length = strlen($data);
        $this->request .= $data;
        if (strlen($this->request) >= 4 && strlen($this->request) == 4 + unpack('N', $this->request)[1]) {
            $request = substr($this->request, 4);
            [$type, , $data, $flags] = Strings::unpackSSH2('CssN', $request);
            $this->request = '';
            if ($type != Agent::SSH_AGENTC_SIGN_REQUEST) {
                throw new UnexpectedValueException('Only SSH_AGENTC_SIGN_REQUEST is supported');
            }
            $packet = Strings::packSSH2('Cs', Agent::SSH_AGENT_SIGN_RESPONSE, self::sign($data, $flags));
            $this->response .= Strings::packSSH2('s', $packet);
        }
        return $length;
    }

    private static function sign(string $data, int $flags): string
    {
        $key = self::$key;
        if ($key instanceof RSA) {
            [$hash, $type] = match ($flags) {
                0 => ['sha1', 'ssh-rsa'],
                Identity::SSH_AGENT_RSA2_256 => ['sha256', 'rsa-sha2-256'],
                Identity::SSH_AGENT_RSA2_512 => ['sha512', 'rsa-sha2-512'],
                default => throw new UnexpectedValueException('Unsupported flags'),
            };
            $signature = $key->withPadding(RSA::SIGNATURE_PKCS1)->withHash($hash)->sign($data);
            return Strings::packSSH2('ss', $type, $signature);
        }
        if ($key instanceof EC) {
            if ($key->getCurve() != 'Ed25519') {
                $key = $key->withHash(match ($key->getCurve()) {
                    'secp256r1' => 'sha256',
                    'secp384r1' => 'sha384',
                    'secp521r1' => 'sha512',
                    default => throw new UnexpectedValueException('Unsupported curve'),
                });
            }
            return $key->withSignatureFormat('SSH2')->sign($data);
        }
        if ($key instanceof DSA) {
            return $key->withHash('sha1')->withSignatureFormat('SSH2')->sign($data);
        }
        throw new UnexpectedValueException('Unsupported key');
    }

    public function stream_read(int $count): string
    {
        $result = substr($this->response, 0, $count);
        $this->response = substr($this->response, $count);
        return $result;
    }

    public function stream_eof(): bool
    {
        return !strlen($this->response);
    }
}
