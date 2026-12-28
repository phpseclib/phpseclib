<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\System\SSH;

use function pack;
use function strlen;
use function substr;

/**
 * Accepts any request and answers with the reply that its URL holds in hex
 */
class FakeAgentStream
{
    public static string $written = '';

    /** @var resource|null */
    public $context;

    private string $reply;

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        $this->reply = pack('H*', substr($path, strlen('agenttest://')));
        self::$written = '';
        return true;
    }

    public function stream_write(string $data): int
    {
        self::$written .= $data;
        return strlen($data);
    }

    public function stream_read(int $count): string
    {
        $data = substr($this->reply, 0, $count);
        $this->reply = substr($this->reply, $count);
        return $data;
    }

    public function stream_eof(): bool
    {
        return !strlen($this->reply);
    }
}
