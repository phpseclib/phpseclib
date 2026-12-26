<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2020-2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\DSA;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use phpseclib4\Crypt\DSA;
use phpseclib4\Crypt\DSA\Parameters;
use phpseclib4\Crypt\DSA\PrivateKey;
use phpseclib4\Crypt\DSA\PublicKey;
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\Exception\KeyConstraintException;
use phpseclib4\Exception\NoKeyLoadedException;
use phpseclib4\Exception\ResourceLimitException;
use phpseclib4\Math\BigInteger;
use phpseclib4\Tests\PhpseclibTestCase;

use function base64_decode;
use function base64_encode;
use function chunk_split;
use function hex2bin;
use function intdiv;
use function preg_match;
use function preg_replace;
use function sprintf;
use function str_repeat;
use function str_replace;
use function strlen;
use function strtolower;

final class LoadDSAKeyTest extends PhpseclibTestCase
{
    public function testBadKey(): void
    {
        $this->expectException(NoKeyLoadedException::class);

        $key = 'zzzzzzzzzzzzzz';
        PublicKeyLoader::load($key);
    }

    public function testPuTTYKey(): void
    {
        $key = 'PuTTY-User-Key-File-2: ssh-dss
Encryption: none
Comment: dsa-key-20161223
Public-Lines: 18
AAAAB3NzaC1kc3MAAAEBAIsH1A8S7goEEneW6D/zJXh1zypZRlKlw7vNaJ7yXi9v
qUkKnTSXK9lR4/nYy4SVTcVApY0sEU2RSDridLTy40ZeMPArH+sxR7lCSZ2AuNq9
sQxu6VtYg1LKGekKYWC+r4TrZoTz2PUyrUd6sYBsYIX4ozbH2ITgYmYL9ONCrLbt
4KsKO2EUE3xN3RHv8CkAp5BraCMw5z4vC43t0bcW63RN2mEvqWOqBFx5qe7uck4j
pH7AvLyvwEye7t5KwJ8P1SMN72u4AWqyXqzLK3Ye0B7hQSFnbz0od4ps3EN+Irsu
Kf20nkGgHKYJwenpIQwHz3xhBhtgiYCdQXb3ril1kd8AAAAVAJmhajsmmqwQqNkd
k4JSJ/Y1SE11AAABADYHKKmAZ0OvCZ58m5CGPfuoX4h4nc5L0p3e0Sozcc9cJ5h3
PvD18ggAf4cLoTpxETnXTFg+30shpKbr2WsE0Jrswe6V2bMaP7Hil6q3WWahLZx6
9bEClnYCTlJkungzFjJmW+M7yd8xBHCBM6r83FKlLJjolJhHDL5DqX/uHP/9H0sl
wncwALro1jTo3JU5oRdzMuLWf9P2MB7sEsoeWk2BOiil1BtKnItuObJgXUCCuaWB
dPJyk4ZVMZZqr+vCnjocRrlQUwlMUG73Ze6KJKM1OgOKMt4PwaqD9oUaKq/gc+Eb
UtCwVR6TEeIEkmazguvbAb6dSJ18TMZ07H6DJngAAAEAYE/7gKVb8P23zYzcfYOv
3zG713/i/LAJ+dW3lQupyWkUnE8wDIht7DwKgcA/Vs73jG7SlqPjcMrNzBHjQE+y
FVCP4xO+wDsh2wZ+KVppVkMljfGpp/0mQ0mQbrmTkaCNZc0ogXwtaI4r7Su2cCq0
HMwrFJFFXXLaTZY49+lkrtP6q8WFOYJGK3WnrWvXyOe9Xnh2o8E1dQJ0RnshdOft
j1KZ4JhOHnGKoz8+sKuchGVhs5VaMbJUur3cC8INaeKvtrEpwW/Ety5iy1iPyps9
S9PlwN0KyVFGWdP2B4Gyj85IXCm3r+JNVoV5tVX9IUBTXnUor7YfWNncwWn56Lc+
RQ==
Private-Lines: 1
AAAAFFMy7BG9rPXwzqZzIY/lqsHEILNf
Private-MAC: 62b92ddd8b341b9414d640c24ba6ae929a78e039
';

        $dsa = PublicKeyLoader::load($key);

        $this->assertInstanceOf(PrivateKey::class, $dsa);
        $this->assertNotEmpty("$dsa");
        $this->assertNotEmpty($dsa->getPublicKey()->toString('PuTTY'));
        $this->assertNotEmpty($dsa->getParameters()->toString('PuTTY'));
        $length = ['L' => 2048, 'N' => 160];
        $this->assertSame($length, $dsa->getLength());

        $dsa = $dsa->withPassword('password');
        $this->assertGreaterThan(0, strlen("$dsa"));

        $arr = $dsa->toArray();
        foreach (['p', 'q', 'g', 'y', 'x'] as $key) {
            $this->assertArrayHasKey($key, $arr);
        }

        $arr = $dsa->getPublickey()->toArray();
        foreach (['p', 'q', 'g', 'y'] as $key) {
            $this->assertArrayHasKey($key, $arr);
        }
    }

    public function testPKCS1Key(): void
    {
        $key = '-----BEGIN DSA PRIVATE KEY-----
MIIDPQIBAAKCAQEAiwfUDxLuCgQSd5boP/MleHXPKllGUqXDu81onvJeL2+pSQqd
NJcr2VHj+djLhJVNxUCljSwRTZFIOuJ0tPLjRl4w8Csf6zFHuUJJnYC42r2xDG7p
W1iDUsoZ6QphYL6vhOtmhPPY9TKtR3qxgGxghfijNsfYhOBiZgv040Kstu3gqwo7
YRQTfE3dEe/wKQCnkGtoIzDnPi8Lje3RtxbrdE3aYS+pY6oEXHmp7u5yTiOkfsC8
vK/ATJ7u3krAnw/VIw3va7gBarJerMsrdh7QHuFBIWdvPSh3imzcQ34iuy4p/bSe
QaAcpgnB6ekhDAfPfGEGG2CJgJ1BdveuKXWR3wIVAJmhajsmmqwQqNkdk4JSJ/Y1
SE11AoIBADYHKKmAZ0OvCZ58m5CGPfuoX4h4nc5L0p3e0Sozcc9cJ5h3PvD18ggA
f4cLoTpxETnXTFg+30shpKbr2WsE0Jrswe6V2bMaP7Hil6q3WWahLZx69bEClnYC
TlJkungzFjJmW+M7yd8xBHCBM6r83FKlLJjolJhHDL5DqX/uHP/9H0slwncwALro
1jTo3JU5oRdzMuLWf9P2MB7sEsoeWk2BOiil1BtKnItuObJgXUCCuaWBdPJyk4ZV
MZZqr+vCnjocRrlQUwlMUG73Ze6KJKM1OgOKMt4PwaqD9oUaKq/gc+EbUtCwVR6T
EeIEkmazguvbAb6dSJ18TMZ07H6DJngCggEAYE/7gKVb8P23zYzcfYOv3zG713/i
/LAJ+dW3lQupyWkUnE8wDIht7DwKgcA/Vs73jG7SlqPjcMrNzBHjQE+yFVCP4xO+
wDsh2wZ+KVppVkMljfGpp/0mQ0mQbrmTkaCNZc0ogXwtaI4r7Su2cCq0HMwrFJFF
XXLaTZY49+lkrtP6q8WFOYJGK3WnrWvXyOe9Xnh2o8E1dQJ0RnshdOftj1KZ4JhO
HnGKoz8+sKuchGVhs5VaMbJUur3cC8INaeKvtrEpwW/Ety5iy1iPyps9S9PlwN0K
yVFGWdP2B4Gyj85IXCm3r+JNVoV5tVX9IUBTXnUor7YfWNncwWn56Lc+RQIUUzLs
Eb2s9fDOpnMhj+WqwcQgs18=
-----END DSA PRIVATE KEY-----';

        $dsa = PublicKeyLoader::load($key);

        $this->assertInstanceOf(PrivateKey::class, $dsa);
        $this->assertNotEmpty("$dsa");
        $this->assertNotEmpty($dsa->getPublicKey()->toString('PKCS1'));
        $this->assertNotEmpty((string) $dsa->getParameters());

        $this->assertFalse($dsa->hasPassword());
        $dsa = $dsa->withPassword('password');
        $this->assertTrue($dsa->hasPassword());
        $dsa = $dsa->withoutPassword();
        $this->assertFalse($dsa->hasPassword());
    }

    public function testParameters(): void
    {
        $key = '-----BEGIN DSA PARAMETERS-----
MIIBHgKBgQDandMycPZNOEwDXpIDSdFODWOQVO5tlnt38wK0X33TJh4wQdqOSiVF
I+g+X8reP43ag3TEHu5bstrk6Znm7y1htTTvXQVTEwp6X3YHXbJG4Faul3g08Vud
3gzV841wToVCMUinl0EOxMYP/CO9/Kvf66KACtqWITzJYBpwAeUKfwIVAM8e3xO8
aityXVRiQRWeZtOI1yq9AoGAbmA+RzIZrtPx1mC5KzrpwgwgNHbbQBT83qeNKjEh
N+S6A47iI5OVvpxd/ZwjdXoYo7D6RxR+3LNcT64DyYrBEZuzQzHeifaO6lBvDSNf
L1cwyXx0KMaaampd34MzOIHbC44SHY+cE3aVVUsnmt6Ur1nQaVYVszl+AO6m8bPm
4Vg=
-----END DSA PARAMETERS-----';
        $key = str_replace(["\n", "\r"], '', $key);
        $dsa = PublicKeyLoader::load($key);

        $this->assertInstanceOf(Parameters::class, $dsa);
        $this->assertSame($key, str_replace(["\n", "\r"], '', "$dsa"));
        $this->assertSame($key, str_replace(["\n", "\r"], '', (string) $dsa->getParameters()));

        $dsa = DSA::loadParameters($key);
        $this->assertInstanceOf(Parameters::class, $dsa);
        $dsa = DSA::loadParametersFormat('PKCS1', $key);
        $this->assertInstanceOf(Parameters::class, $dsa);
        $dsa = PublicKeyLoader::loadParameters($key);
        $this->assertInstanceOf(Parameters::class, $dsa);
    }

    public function testPKCS8Public(): void
    {
        $key = '-----BEGIN PUBLIC KEY-----
MIIBtjCCASsGByqGSM44BAEwggEeAoGBANqd0zJw9k04TANekgNJ0U4NY5BU7m2W
e3fzArRffdMmHjBB2o5KJUUj6D5fyt4/jdqDdMQe7luy2uTpmebvLWG1NO9dBVMT
CnpfdgddskbgVq6XeDTxW53eDNXzjXBOhUIxSKeXQQ7Exg/8I738q9/rooAK2pYh
PMlgGnAB5Qp/AhUAzx7fE7xqK3JdVGJBFZ5m04jXKr0CgYBuYD5HMhmu0/HWYLkr
OunCDCA0dttAFPzep40qMSE35LoDjuIjk5W+nF39nCN1ehijsPpHFH7cs1xPrgPJ
isERm7NDMd6J9o7qUG8NI18vVzDJfHQoxppqal3fgzM4gdsLjhIdj5wTdpVVSyea
3pSvWdBpVhWzOX4A7qbxs+bhWAOBhAACgYBTpSKcKoVKw+hglVClqvqQdNKGC4a+
XC4lOh2221ZrTgy/sN92vT7cdBn4ydHoth6/bD236L/FYfiX4S4mOczPhrv/l/2u
ZpmyOpXM/0opRMIRdmqVW4ardBFNokmlqngwcbaptfRnk9W2cQtx0lmKy6X/vnis
3AElwP86TYgBhw==
-----END PUBLIC KEY-----';

        $dsa = PublicKeyLoader::load($key);

        $this->assertInstanceOf(PublicKey::class, $dsa);
        $this->assertNotEmpty("$dsa");
    }

    public function testPKCS8Private(): void
    {
        $key = '-----BEGIN PRIVATE KEY-----
MIIBSgIBADCCASsGByqGSM44BAEwggEeAoGBANqd0zJw9k04TANekgNJ0U4NY5BU
7m2We3fzArRffdMmHjBB2o5KJUUj6D5fyt4/jdqDdMQe7luy2uTpmebvLWG1NO9d
BVMTCnpfdgddskbgVq6XeDTxW53eDNXzjXBOhUIxSKeXQQ7Exg/8I738q9/rooAK
2pYhPMlgGnAB5Qp/AhUAzx7fE7xqK3JdVGJBFZ5m04jXKr0CgYBuYD5HMhmu0/HW
YLkrOunCDCA0dttAFPzep40qMSE35LoDjuIjk5W+nF39nCN1ehijsPpHFH7cs1xP
rgPJisERm7NDMd6J9o7qUG8NI18vVzDJfHQoxppqal3fgzM4gdsLjhIdj5wTdpVV
Syea3pSvWdBpVhWzOX4A7qbxs+bhWAQWAhQiF7sFfCtZ7oOgCb2aJ9ySC9sTug==
-----END PRIVATE KEY-----';

        $dsa = PublicKeyLoader::load($key);

        $this->assertInstanceOf(PrivateKey::class, $dsa);
        $this->assertNotEmpty("$dsa");
    }

    public function testPuTTYBadMAC(): void
    {
        $this->expectException(NoKeyLoadedException::class);

        $key = 'PuTTY-User-Key-File-2: ssh-dss
Encryption: none
Comment: dsa-key-20161223
Public-Lines: 18
AAAAB3NzaC1kc3MAAAEBAIsH1A8S7goEEneW6D/zJXh1zypZRlKlw7vNaJ7yXi9v
qUkKnTSXK9lR4/nYy4SVTcVApY0sEU2RSDridLTy40ZeMPArH+sxR7lCSZ2AuNq9
sQxu6VtYg1LKGekKYWC+r4TrZoTz2PUyrUd6sYBsYIX4ozbH2ITgYmYL9ONCrLbt
4KsKO2EUE3xN3RHv8CkAp5BraCMw5z4vC43t0bcW63RN2mEvqWOqBFx5qe7uck4j
pH7AvLyvwEye7t5KwJ8P1SMN72u4AWqyXqzLK3Ye0B7hQSFnbz0od4ps3EN+Irsu
Kf20nkGgHKYJwenpIQwHz3xhBhtgiYCdQXb3ril1kd8AAAAVAJmhajsmmqwQqNkd
k4JSJ/Y1SE11AAABADYHKKmAZ0OvCZ58m5CGPfuoX4h4nc5L0p3e0Sozcc9cJ5h3
PvD18ggAf4cLoTpxETnXTFg+30shpKbr2WsE0Jrswe6V2bMaP7Hil6q3WWahLZx6
9bEClnYCTlJkungzFjJmW+M7yd8xBHCBM6r83FKlLJjolJhHDL5DqX/uHP/9H0sl
wncwALro1jTo3JU5oRdzMuLWf9P2MB7sEsoeWk2BOiil1BtKnItuObJgXUCCuaWB
dPJyk4ZVMZZqr+vCnjocRrlQUwlMUG73Ze6KJKM1OgOKMt4PwaqD9oUaKq/gc+Eb
UtCwVR6TEeIEkmazguvbAb6dSJ18TMZ07H6DJngAAAEAYE/7gKVb8P23zYzcfYOv
3zG713/i/LAJ+dW3lQupyWkUnE8wDIht7DwKgcA/Vs73jG7SlqPjcMrNzBHjQE+y
FVCP4xO+wDsh2wZ+KVppVkMljfGpp/0mQ0mQbrmTkaCNZc0ogXwtaI4r7Su2cCq0
HMwrFJFFXXLaTZY49+lkrtP6q8WFOYJGK3WnrWvXyOe9Xnh2o8E1dQJ0RnshdOft
j1KZ4JhOHnGKoz8+sKuchGVhs5VaMbJUur3cC8INaeKvtrEpwW/Ety5iy1iPyps9
S9PlwN0KyVFGWdP2B4Gyj85IXCm3r+JNVoV5tVX9IUBTXnUor7YfWNncwWn56Lc+
RQ==
Private-Lines: 1
AAAAFFMy7BG9rPXwzqZzIY/lqsHEILNf
Private-MAC: aaaaaadd8b341b9414d640c24ba6ae929a78e039
';

        PublicKeyLoader::load($key);
    }

    public function testXML(): void
    {
        $key = '-----BEGIN PUBLIC KEY-----
MIIBtjCCASsGByqGSM44BAEwggEeAoGBANqd0zJw9k04TANekgNJ0U4NY5BU7m2W
e3fzArRffdMmHjBB2o5KJUUj6D5fyt4/jdqDdMQe7luy2uTpmebvLWG1NO9dBVMT
CnpfdgddskbgVq6XeDTxW53eDNXzjXBOhUIxSKeXQQ7Exg/8I738q9/rooAK2pYh
PMlgGnAB5Qp/AhUAzx7fE7xqK3JdVGJBFZ5m04jXKr0CgYBuYD5HMhmu0/HWYLkr
OunCDCA0dttAFPzep40qMSE35LoDjuIjk5W+nF39nCN1ehijsPpHFH7cs1xPrgPJ
isERm7NDMd6J9o7qUG8NI18vVzDJfHQoxppqal3fgzM4gdsLjhIdj5wTdpVVSyea
3pSvWdBpVhWzOX4A7qbxs+bhWAOBhAACgYBTpSKcKoVKw+hglVClqvqQdNKGC4a+
XC4lOh2221ZrTgy/sN92vT7cdBn4ydHoth6/bD236L/FYfiX4S4mOczPhrv/l/2u
ZpmyOpXM/0opRMIRdmqVW4ardBFNokmlqngwcbaptfRnk9W2cQtx0lmKy6X/vnis
3AElwP86TYgBhw==
-----END PUBLIC KEY-----';

        $dsa = PublicKeyLoader::load($key);
        $xml = $dsa->toString('XML');
        $this->assertStringContainsString('DSAKeyValue', $xml);

        $dsa = PublicKeyLoader::load($xml);
        $pkcs8 = $dsa->toString('PKCS8');

        $this->assertSame(
            strtolower(preg_replace('#\s#', '', $pkcs8)),
            strtolower(preg_replace('#\s#', '', $key))
        );
    }

    public function testXMLDoctype(): void
    {
        $key = '-----BEGIN PUBLIC KEY-----
MIIBtjCCASsGByqGSM44BAEwggEeAoGBANqd0zJw9k04TANekgNJ0U4NY5BU7m2W
e3fzArRffdMmHjBB2o5KJUUj6D5fyt4/jdqDdMQe7luy2uTpmebvLWG1NO9dBVMT
CnpfdgddskbgVq6XeDTxW53eDNXzjXBOhUIxSKeXQQ7Exg/8I738q9/rooAK2pYh
PMlgGnAB5Qp/AhUAzx7fE7xqK3JdVGJBFZ5m04jXKr0CgYBuYD5HMhmu0/HWYLkr
OunCDCA0dttAFPzep40qMSE35LoDjuIjk5W+nF39nCN1ehijsPpHFH7cs1xPrgPJ
isERm7NDMd6J9o7qUG8NI18vVzDJfHQoxppqal3fgzM4gdsLjhIdj5wTdpVVSyea
3pSvWdBpVhWzOX4A7qbxs+bhWAOBhAACgYBTpSKcKoVKw+hglVClqvqQdNKGC4a+
XC4lOh2221ZrTgy/sN92vT7cdBn4ydHoth6/bD236L/FYfiX4S4mOczPhrv/l/2u
ZpmyOpXM/0opRMIRdmqVW4ardBFNokmlqngwcbaptfRnk9W2cQtx0lmKy6X/vnis
3AElwP86TYgBhw==
-----END PUBLIC KEY-----';

        $xml = PublicKeyLoader::load($key)->toString('XML');
        preg_match('#<Y>(.+)</Y>#', $xml, $matches);
        $xml = '<?xml version="1.0"?><!DOCTYPE DSAKeyValue [<!ENTITY y "' . $matches[1] . '">]>' .
            str_replace($matches[0], '<Y>&y;</Y>', $xml);

        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load($xml);
    }

    public function testOpenSSHPrivate(): void
    {
        $key = '-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABswAAAAdzc2gtZH
NzAAAAgQDpE1/71V6uuaeEqbaAzoEsA1kdJBZh9In3/VlCXwvlJ6zz8KSzbQxrC45sO7y9
fMwD5QyWEphVeIXO/NSfcZhK/SD/D+N1Zx52Ku2KEFTb3dAhfNGe9yhsrAVI5WyE4lS2qe
e5fLNnh138hYAdN7ENRoUAQ3I6Hk9HAIn+ltHMmQAAABUA95iPdxHL3ikkmZd1X5WhQFTI
+9sAAACBAMcn1PdWdUmE8D4KP6g0rq4KAElZc904mYX+bHQNMXONm4BrsScn3/iOf370Ea
iUgkomo+CSP2H8S3pLBNbiQW7AzS9TGT782FlG/bXf8kSMFb7IzAuFmQMeouLZo40AwHEv
7PpdzrXs6GRQ0vwJlNoqoUAUi9MMhexDzpGMbNjqAAAAgQCU1JuJZDzpk+cBgEdRTRGx6m
JZkP9vHP7ctUhgKZcAPSyd8keN8gQCpvmZuK1ADtd/+pXBxbQBAPb1+p8wAgqDU4m8+LFf
2igKtb8mf8qp/ghxV08/Tzf5WfcDWPxOesdlN48qLbSmUgsO7gq/1vodebMSHcduV4JTq8
ix5Ey87QAAAeiOLNHLjizRywAAAAdzc2gtZHNzAAAAgQDpE1/71V6uuaeEqbaAzoEsA1kd
JBZh9In3/VlCXwvlJ6zz8KSzbQxrC45sO7y9fMwD5QyWEphVeIXO/NSfcZhK/SD/D+N1Zx
52Ku2KEFTb3dAhfNGe9yhsrAVI5WyE4lS2qee5fLNnh138hYAdN7ENRoUAQ3I6Hk9HAIn+
ltHMmQAAABUA95iPdxHL3ikkmZd1X5WhQFTI+9sAAACBAMcn1PdWdUmE8D4KP6g0rq4KAE
lZc904mYX+bHQNMXONm4BrsScn3/iOf370EaiUgkomo+CSP2H8S3pLBNbiQW7AzS9TGT78
2FlG/bXf8kSMFb7IzAuFmQMeouLZo40AwHEv7PpdzrXs6GRQ0vwJlNoqoUAUi9MMhexDzp
GMbNjqAAAAgQCU1JuJZDzpk+cBgEdRTRGx6mJZkP9vHP7ctUhgKZcAPSyd8keN8gQCpvmZ
uK1ADtd/+pXBxbQBAPb1+p8wAgqDU4m8+LFf2igKtb8mf8qp/ghxV08/Tzf5WfcDWPxOes
dlN48qLbSmUgsO7gq/1vodebMSHcduV4JTq8ix5Ey87QAAABQhHEzWiduF4V0DestSnJ3q
9GNNTQAAAAxyb290QHZhZ3JhbnQBAgMEBQ==
-----END OPENSSH PRIVATE KEY-----';

        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PrivateKey::class, $key);

        $key2 = PublicKeyLoader::load($key->toString('OpenSSH'));
        $this->assertInstanceOf(PrivateKey::class, $key2);

        $sig = $key->sign('zzz');

        $key = 'ssh-dss AAAAB3NzaC1kc3MAAACBAOkTX/vVXq65p4SptoDOgSwDWR0kFmH0iff9WUJfC+UnrPPwpLNtDGsLjmw7vL18zAPlDJYSmFV4hc781J9xmEr9IP8P43VnHnYq7YoQVNvd0CF80Z73KGysBUjlbITiVLap57l8s2eHXfyFgB03sQ1GhQBDcjoeT0cAif6W0cyZAAAAFQD3mI93EcveKSSZl3VflaFAVMj72wAAAIEAxyfU91Z1SYTwPgo/qDSurgoASVlz3TiZhf5sdA0xc42bgGuxJyff+I5/fvQRqJSCSiaj4JI/YfxLeksE1uJBbsDNL1MZPvzYWUb9td/yRIwVvsjMC4WZAx6i4tmjjQDAcS/s+l3OtezoZFDS/AmU2iqhQBSL0wyF7EPOkYxs2OoAAACBAJTUm4lkPOmT5wGAR1FNEbHqYlmQ/28c/ty1SGAplwA9LJ3yR43yBAKm+Zm4rUAO13/6lcHFtAEA9vX6nzACCoNTibz4sV/aKAq1vyZ/yqn+CHFXTz9PN/lZ9wNY/E56x2U3jyottKZSCw7uCr/W+h15sxIdx25XglOryLHkTLzt root@vagrant';
        $key = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $key);

        $this->assertTrue($key->verify('zzz', $sig));
    }

    #[Group('github2149')]
    public function testInvalidVersion(): void
    {
        $key = '-----BEGIN DSA PRIVATE KEY-----
MIIBugIBEQKBgQCHc0onPSpqqR3lE69+wLgJJ4LISkPPLwxbPnO1mSJNnjhvucXC
NjmetDFkPSO2R3MkruD4MCLkKlvIEnIhH8pG32R7GNHLubIp/qcjRJ7NXtS5cG6p
LU4I1NWlekKUBAjQP2plM3U81Ut3JM39qGYZTM8NPGH0uWTIFn8PpVEzUwIVAIW0
sPS7m+gJzXCJ6brM/y4iSyzxAoGAZOMeOwOLp3iOcd5AjbXkdDIBSggMQeHbkD9f
ztMLhhxLaMvygncP6DOIxpmC1LU+APB+DSqyIwhm2ag0Fuo7QYpF4nzZGeX7VWem
WnGgcKSzkMStlGueW1lnFkrUcRk8H8IksuZtxiNSgDMvPsxRxLx9m1pulbNI9Izh
QDkxDAACgYAP0fYZ4Nytae+Xm870Q1PC6kkI3DHKLxnJEudKqRzuMvaa5DauXC30
L2Ifb93GBciTKPd/LAK6EcVnXiIgp/U1eTqzgNjzKAjJRIRBg70a2tbYJ71dRHOW
FqdGw3uIr1Hu9IZQk0qzyS0WP7ADXmhCsAqHMiCgwrHy/CYIo950EwIUErkN0hjz
Mf7Jz8+drwf9tboRi44=
    -----END DSA PRIVATE KEY-----';
        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load($key);
    }

    private static function derInteger(string $h): string
    {
        return '02' . sprintf('%02x', strlen($h) / 2) . $h;
    }

    // PKCS#8 DSA private key { 0, { id-dsa, { p, q, g } }, OCTET STRING { INTEGER x } }
    private static function pkcs8Key(string $p, string $q, string $g, string $x): string
    {
        $params = self::derInteger($p) . self::derInteger($q) . self::derInteger($g);
        $alg = '06072a8648ce380401' . '30' . sprintf('%02x', strlen($params) / 2) . $params;
        $priv = '04' . sprintf('%02x', strlen(self::derInteger($x)) / 2) . self::derInteger($x);
        $body = '020100' . '30' . sprintf('%02x', strlen($alg) / 2) . $alg . $priv;
        return hex2bin('30' . sprintf('%02x', strlen($body) / 2) . $body);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function outOfRangeKeys(): array
    {
        return [
            'p = 0' => [self::pkcs8Key('00', '7994', '7f0f', '01')],
            'q = 0' => [self::pkcs8Key('17', '00', '05', '01')],
            'g = p' => [self::pkcs8Key('17', '0b', '17', '01')],
            'x = 0' => [self::pkcs8Key('17', '0b', '05', '00')],
            'x = q' => [self::pkcs8Key('17', '0b', '05', '0b')],
        ];
    }

    /**
     * Parameters and keys out of range used to load, and p = 0 or q = 0 then made toString()
     * or sign() fail with a DivisionByZeroError
     */
    #[DataProvider('outOfRangeKeys')]
    public function testOutOfRangeKeysAreRejected(string $key): void
    {
        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::load($key);
    }

    /**
     * @return array{p: BigInteger, q: BigInteger, g: BigInteger, y: BigInteger}
     */
    private static function rawKey(int $pBits, int $qBits): array
    {
        return [
            'p' => new BigInteger("\x80" . str_repeat("\0", intdiv($pBits, 8) - 2) . "\x01", 256),
            'q' => new BigInteger("\x80" . str_repeat("\0", intdiv($qBits, 8) - 2) . "\x01", 256),
            'g' => new BigInteger(2),
            'y' => new BigInteger(2),
        ];
    }

    public function testPSizeLimit(): void
    {
        $this->assertInstanceOf(PublicKey::class, DSA::loadFormat('Raw', self::rawKey(10000, 256)));

        $this->expectException(ResourceLimitException::class);
        DSA::loadFormat('Raw', self::rawKey(10008, 256));
    }

    public function testQSizeLimit(): void
    {
        $this->expectException(ResourceLimitException::class);
        DSA::loadFormat('Raw', self::rawKey(2048, 264));
    }

    /**
     * OpenSSL only accepts q's of 160, 224 or 256 bits
     */
    public function testQSize(): void
    {
        foreach ([160, 224, 256] as $qBits) {
            $this->assertInstanceOf(PublicKey::class, DSA::loadFormat('Raw', self::rawKey(2048, $qBits)));
        }
        foreach ([16, 128, 200] as $qBits) {
            try {
                DSA::loadFormat('Raw', self::rawKey(2048, $qBits));
                $this->fail("A $qBits-bit q should have been rejected");
            } catch (KeyConstraintException) {
            }
        }
    }

    /**
     * Data after the end of the key, per RFC 4253 § 6.6, should be rejected
     */
    public function testOpenSSHPublicKeyWithTrailingData(): void
    {
        $key = 'AAAAB3NzaC1kc3MAAACBAOr3+axZnzhYz7DkPRpAas7n6M8HIg9Re/bqzzRzxiN94BVIDBJ03zr1k88FgPri/6lKA/0uR8Yc6NT9mthnIL9jDMU1Pid8JgC19mR5ifQvZiMxRCNK2cESo0JgiaRzY83zV7yHE0EVB7jyUECcR2inRPnSvtamEyNSxR1sO4CdAAAAFQCJAgIQFJ+144N48EhCb3dsn+HyXwAAAIEA0pTMngI0cNzBeUpp+GbVKnQdM2eExj6ZR20Cc6eAFHtfc4cAHsSx8r0pbKEH1qd7KvULXJpFTtzvWt3BqFx2ovDuoNCDAnfzFJD2Ub+BxreP645WbyRsBkcE5T820M7kmpRXHZsscziU6dyWI8nPI+TEv7n3FT/kRwussA0bqQIAAACASmIlrMf4J6iN2NX8BWpeunKRHxWhbqVvqt8OVFdJjncTB7W5XSrS+9VjU0NKoKBZYUOpYSNwn0uA5f2Gcw8wouscSQ2UqD1UrUiRISrNluLbv07/5ikZRZ4/tJLv+vv7mo8ToqGTVLnADRJjqRSRoCZMmBGdXid/SVMIyrpEh20=';

        $dsa = PublicKeyLoader::load("ssh-dss $key comment\n");
        $this->assertInstanceOf(PublicKey::class, $dsa);
        $this->assertSame('comment', $dsa->getComment());

        foreach (["\0", "\0\0\0\5extra"] as $suffix) {
            try {
                PublicKeyLoader::load('ssh-dss ' . base64_encode(base64_decode($key) . $suffix));
                $this->fail('Key with ' . strlen($suffix) . ' bytes of trailing data should not have loaded');
            } catch (NoKeyLoadedException $e) {
                $this->addToAssertionCount(1);
            }
        }
    }

    /**
     * Per RFC 4716 § 3.3 headers with unrecognized tags MUST be ignored
     *
     * Previously headers were merged into the key's components, which let an "x" header turn a public key into a
     * (broken) private key
     */
    public function testRFC4716IgnoresUnknownHeaders(): void
    {
        $key = "---- BEGIN SSH2 PUBLIC KEY ----\r\n" .
               "x: 12345\r\n" .
               "Comment: \"test\"\r\n" .
               chunk_split('AAAAB3NzaC1kc3MAAACBAOr3+axZnzhYz7DkPRpAas7n6M8HIg9Re/bqzzRzxiN94BVIDBJ03zr1k88FgPri/6lKA/0uR8Yc6NT9mthnIL9jDMU1Pid8JgC19mR5ifQvZiMxRCNK2cESo0JgiaRzY83zV7yHE0EVB7jyUECcR2inRPnSvtamEyNSxR1sO4CdAAAAFQCJAgIQFJ+144N48EhCb3dsn+HyXwAAAIEA0pTMngI0cNzBeUpp+GbVKnQdM2eExj6ZR20Cc6eAFHtfc4cAHsSx8r0pbKEH1qd7KvULXJpFTtzvWt3BqFx2ovDuoNCDAnfzFJD2Ub+BxreP645WbyRsBkcE5T820M7kmpRXHZsscziU6dyWI8nPI+TEv7n3FT/kRwussA0bqQIAAACASmIlrMf4J6iN2NX8BWpeunKRHxWhbqVvqt8OVFdJjncTB7W5XSrS+9VjU0NKoKBZYUOpYSNwn0uA5f2Gcw8wouscSQ2UqD1UrUiRISrNluLbv07/5ikZRZ4/tJLv+vv7mo8ToqGTVLnADRJjqRSRoCZMmBGdXid/SVMIyrpEh20=', 64, "\r\n") .
               '---- END SSH2 PUBLIC KEY ----';

        $dsa = PublicKeyLoader::load($key);
        $this->assertInstanceOf(PublicKey::class, $dsa);
        $this->assertSame('test', $dsa->getComment());
    }
}
