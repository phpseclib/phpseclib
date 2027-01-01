<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Net;

use Psr\Log\AbstractLogger;

use function array_column;

final class RecordingLogger extends AbstractLogger
{
    /**
     * @var list<array{level: mixed, message: string, context: array<mixed>}>
     */
    public array $records = [];

    /**
     * @param array<mixed> $context
     */
    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $this->records[] = ['level' => $level, 'message' => (string) $message, 'context' => $context];
    }

    /**
     * @return list<string>
     */
    public function getMessages(): array
    {
        return array_column($this->records, 'message');
    }
}
