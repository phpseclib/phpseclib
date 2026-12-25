<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Net;

use function min;
use function str_repeat;

/**
 * A stream that can't be read past its first self::READABLE bytes
 */
class FailingStream
{
    public const READABLE = 100000;

    /** @var resource|null */
    public $context;

    private int $position = 0;

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        return true;
    }

    public function stream_read(int $count): string|false
    {
        $count = min($count, self::READABLE - $this->position);
        if (!$count) {
            return false;
        }
        $this->position += $count;
        return str_repeat('a', $count);
    }

    public function stream_eof(): bool
    {
        return false;
    }

    /**
     * @return array{size: int}
     */
    public function stream_stat(): array
    {
        return ['size' => 2 * self::READABLE];
    }
}
