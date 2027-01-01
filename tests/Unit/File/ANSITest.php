<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2015-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\File;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\File\ANSI;
use phpseclib4\Tests\PhpseclibTestCase;

use function explode;
use function range;
use function str_repeat;
use function strip_tags;

final class ANSITest extends PhpseclibTestCase
{
    public function testColorChangesPreserveEarlierCells(): void
    {
        $ansi = new ANSI();
        $ansi->appendString("ab\x1B[31m<&\x1B[3");
        $ansi->appendString("2mcd\x1B[0me");

        $expected = '<pre width="80" style="color: white; background: black">ab';
        $expected .= '<span style="color: red">&lt;&amp;</span>';
        $expected .= '<span style="color: green">cd</span>e</pre>';
        $this->assertSame($expected, $ansi->getScreen());
    }

    public function testColorChangesInOneStringPreserveEarlierCells(): void
    {
        $ansi = new ANSI();
        $ansi->appendString("\x1B[31mred\x1B[38m\x1B[32mgreen");

        $expected = '<pre width="80" style="color: white; background: black">';
        $expected .= '<span style="color: red">red</span><span style="color: green">green</span></pre>';
        $this->assertSame($expected, $ansi->getScreen());
    }

    public function testWrapBeforeNextPrintableCharacter(): void
    {
        $ansi = new ANSI();
        $ansi->setDimensions(4, 3);
        $ansi->appendString('1234');
        $ansi->appendString("5678\r\n9");
        $this->assertSame("1234\r\n5678\r\n9", strip_tags($ansi->getScreen()));
    }

    public function testCursorForwardPreservesText(): void
    {
        $ansi = new ANSI();
        $ansi->appendString("abc\x1B[3CX");
        $this->assertSame('abc   X', strip_tags($ansi->getScreen()));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function cursorMoves(): array
    {
        return [
            'shell rubout' => ["abc\x08 \x08\r\nX", "ab \r\nX"],
            'backspace at left edge' => ["ab\r\x08X", 'Xb'],
            'backspace after last column' => ["abcd\x08X", 'abXd'],
            'left after last column' => ["abcd\x1B[1DX", 'abXd'],
            'up after last column' => ["ab\r\ncdef\x1B[AX", "ab X\r\ncdef"],
            'down after last column' => ["abcd\x1B[BX", "abcd\r\n   X"],
            'up' => ["ab\r\ncd\x1B[AX", "abX\r\ncd"],
            'up with zero' => ["ab\r\ncd\x1B[0AX", "abX\r\ncd"],
            'up with count' => ["ab\r\ncd\r\nef\x1B[2AX", "abX\r\ncd\r\nef"],
            'down' => ["ab\x1B[BX", "ab\r\n  X"],
            'down with zero' => ["ab\x1B[0BX", "ab\r\n  X"],
            'right' => ["a\x1B[CX", 'a X'],
            'right with zero' => ["a\x1B[0CX", 'a X'],
            'left' => ["ab\x1B[DX", 'aX'],
            'left with zero' => ["ab\x1B[0DX", 'aX'],
            'top edge' => ["ab\r\nc\x1B[50AX", "aX\r\nc"],
            'bottom edge' => ["a\x1B[50BX", "a\r\n\r\n X"],
            'right edge' => ["a\x1B[50CX", 'a  X'],
            'left edge' => ["ab\x1B[50DX", 'Xb'],
            'position with row only' => ["a\x1B[3HX", "a\r\n\r\nX"],
            'position with omitted row' => ["a\r\nb\x1B[;3HX", "a X\r\nb"],
            'position with omitted column' => ["a\x1B[3;HX", "a\r\n\r\nX"],
            'position with both omitted' => ["a\r\nb\x1B[;HX", "X\r\nb"],
            'position with zero row' => ["a\r\nb\x1B[0;3HX", "a X\r\nb"],
            'position with zero column' => ["a\x1B[3;0HX", "a\r\n\r\nX"],
            'position beyond edges' => ["a\x1B[50;50HX", "a\r\n\r\n   X"],
            'alternate position' => ["a\x1B[2;3fX", "a\r\n  X"],
            'alternate home' => ["a\r\nb\x1B[fX", "X\r\nb"],
        ];
    }

    #[DataProvider('cursorMoves')]
    public function testCursorMoves(string $input, string $expected): void
    {
        $ansi = new ANSI();
        $ansi->setDimensions(4, 3);
        $ansi->appendString($input);
        $this->assertSame($expected, strip_tags($ansi->getScreen()));
    }

    public function testBackspacePreservesCellColor(): void
    {
        $ansi = new ANSI();
        $ansi->appendString("a\x1B[31mb\x1B[0m\x08");

        $this->assertSame('ab', strip_tags($ansi->getScreen()));
        $this->assertStringContainsString('<span style="color: red">b</span>', $ansi->getScreen());
    }

    public function testHistoryLimit(): void
    {
        $ansi = new ANSI();
        $ansi->setDimensions(4, 2);
        $ansi->setHistory(1);
        $ansi->appendString("A\r\nB\r\nC\r\nD");
        $this->assertSame("B\r\nC\r\nD", strip_tags($ansi->getHistory()));
        $ansi->setHistory(0);
        $this->assertSame($ansi->getScreen(), $ansi->getHistory());
    }

    public function testHistoryUsesOnePreformattedBlock(): void
    {
        $ansi = new ANSI();
        $ansi->setDimensions(4, 1);
        $ansi->appendString("\x1B[31mred\x1B[0m\r\n<&");
        $expected = '<pre width="4" style="color: white; background: black">';
        $expected .= '<span style="color: red">red</span>' . "\r\n" . '&lt;&amp;</pre>';
        $this->assertSame($expected, $ansi->getHistory());
    }

    public function testCase1(): void
    {
        $str = "\x1B[07m"; // turn reverse video on
        $str .= "aaaaaaaaaaaaaaaaaa";
        $str .= "\x1B[10D"; // move cursor left 10 lines
        $str .= "\x1B[m"; // reset everything
        $str .= "bbb";

        $ansi = new ANSI();
        $ansi->appendString($str);

        $expected = '<pre width="80" style="color: white; background: black">';
        $expected .= '<span style="color: black"><span style="background: white">aaaaaaaa</span></span>';
        $expected .= 'bbb';
        $expected .= '<span style="color: black"><span style="background: white">aaaaaaa</span></span>';
        $expected .= '</pre>';

        $this->assertSame($ansi->getScreen(), $expected);
    }

    public function testCaseJ(): void
    {
        $str = "\x1B[H"; // Move cursor to upper left corner
        $str .= "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        $str .= "\x1B[H"; // Move cursor to upper left corner
        $str .= "\x1B[J"; // Clear screen from cursor down

        $ansi = new ANSI();
        $ansi->appendString($str);

        $expected = '<pre width="80" style="color: white; background: black">';
        $expected .= '</pre>';

        $this->assertSame($ansi->getScreen(), $expected);
    }

    public function testLineOverflow(): void
    {
        $str = '';
        foreach (range('a', 'y') as $char) {
            $str .= "$char\r\n";
        }
        $str .= str_repeat('z', 100);

        $ansi = new ANSI();
        $ansi->appendString($str);

        $screen = $ansi->getScreen();

        $lines = explode("\r\n", $screen);
        $this->assertCount(24, $lines);
        $this->assertSame(str_repeat('z', 80), $lines[22]);
    }
}
