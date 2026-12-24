<?php
/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2014 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

require_once 'File/ANSI.php';

class Unit_File_ANSITest extends PhpseclibTestCase
{
    public function testColorChangesPreserveEarlierCells()
    {
        $ansi = new File_ANSI();
        $ansi->appendString("ab\x1B[31m<&\x1B[3");
        $ansi->appendString("2mcd\x1B[0me");

        $expected = '<pre width="80" style="color: white; background: black">ab';
        $expected.= '<span style="color: red">&lt;&amp;</span>';
        $expected.= '<span style="color: green">cd</span>e</pre>';
        $this->assertSame($expected, $ansi->getScreen());
    }

    public function testColorChangesInOneStringPreserveEarlierCells()
    {
        $ansi = new File_ANSI();
        $ansi->appendString("\x1B[31mred\x1B[38m\x1B[32mgreen");

        $expected = '<pre width="80" style="color: white; background: black">';
        $expected.= '<span style="color: red">red</span><span style="color: green">green</span></pre>';
        $this->assertSame($expected, $ansi->getScreen());
    }

    public function testCase1()
    {
        $str = "\x1B[07m"; // turn reverse video on
        $str.= "aaaaaaaaaaaaaaaaaa";
        $str.= "\x1B[10D"; // move cursor left 10 lines
        $str.= "\x1B[m"; // reset everything
        $str.= "bbb";

        $ansi = new File_ANSI();
        $ansi->appendString($str);

        $expected = '<pre width="80" style="color: white; background: black">';
        $expected.= '<span style="color: black"><span style="background: white">aaaaaaaa</span></span>';
        $expected.= 'bbb';
        $expected.= '<span style="color: black"><span style="background: white">aaaaaaa</span></span>';
        $expected.= '</pre>';

        $this->assertSame($ansi->getScreen(), $expected);
    }

    public function testLineOverflow()
    {
        $str = '';
        foreach (range('a', 'y') as $char) {
            $str.= "$char\r\n";
        }
        $str.= str_repeat('z', 100);

        $ansi = new File_ANSI();
        $ansi->appendString($str);

        $screen = $ansi->getScreen();

        $lines = explode("\r\n", $screen);
        $this->assertSame(24, count($lines));
        $this->assertSame(str_repeat('z', 80), $lines[22]);
    }
}
