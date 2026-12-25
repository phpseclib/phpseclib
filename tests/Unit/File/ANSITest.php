<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2014 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\File;

use phpseclib3\File\ANSI;
use phpseclib3\Tests\PhpseclibTestCase;

class ANSITest extends PhpseclibTestCase
{
    public function testColorChangesPreserveEarlierCells()
    {
        $ansi = new ANSI();
        $ansi->appendString("ab\x1B[31m<&\x1B[3");
        $ansi->appendString("2mcd\x1B[0me");

        $expected = '<pre width="80" style="color: white; background: black">ab';
        $expected .= '<span style="color: red">&lt;&amp;</span>';
        $expected .= '<span style="color: green">cd</span>e</pre>';
        $this->assertSame($expected, $ansi->getScreen());
    }

    public function testColorChangesInOneStringPreserveEarlierCells()
    {
        $ansi = new ANSI();
        $ansi->appendString("\x1B[31mred\x1B[38m\x1B[32mgreen");

        $expected = '<pre width="80" style="color: white; background: black">';
        $expected .= '<span style="color: red">red</span><span style="color: green">green</span></pre>';
        $this->assertSame($expected, $ansi->getScreen());
    }

    public function testWrapBeforeNextPrintableCharacter()
    {
        $ansi = new ANSI();
        $ansi->setDimensions(4, 3);
        $ansi->appendString('1234');
        $ansi->appendString("5678\r\n9");
        $this->assertSame("1234\r\n5678\r\n9", strip_tags($ansi->getScreen()));
    }

    public function testCursorForwardPreservesText()
    {
        $ansi = new ANSI();
        $ansi->appendString("abc\x1B[3CX");
        $this->assertSame('abc   X', strip_tags($ansi->getScreen()));
    }

    public function testHistoryLimit()
    {
        $ansi = new ANSI();
        $ansi->setDimensions(4, 2);
        $ansi->setHistory(1);
        $ansi->appendString("A\r\nB\r\nC\r\nD");
        $this->assertSame("B\r\nC\r\nD", strip_tags($ansi->getHistory()));
        $ansi->setHistory(0);
        $this->assertSame($ansi->getScreen(), $ansi->getHistory());
    }

    public function testHistoryUsesOnePreformattedBlock()
    {
        $ansi = new ANSI();
        $ansi->setDimensions(4, 1);
        $ansi->appendString("\x1B[31mred\x1B[0m\r\n<&");
        $expected = '<pre width="4" style="color: white; background: black">';
        $expected .= '<span style="color: red">red</span>' . "\r\n" . '&lt;&amp;</pre>';
        $this->assertSame($expected, $ansi->getHistory());
    }

    public function testCase1()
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

    public function testCaseJ()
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

    public function testLineOverflow()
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
