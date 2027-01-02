"""
What archives are encrypted with: ZIP in both its ways, 7z, and RAR 3 to 5.

Nothing is broken here. A password is turned into a key as the archiver does it,
and what comes out is checked against what the archive has to check it with.

Two things make this fast enough without anything installed. AES is done on all
blocks at once (`aes.py`), and the keys of 7z and RAR 3, a hash over the same few
bytes half a million times with a number behind them, are hashed from strings of
65,536 of those, in which only the number has to change.

After the specifications: APPNOTE 6.1 for ZIP, WinZip's AE-1 and AE-2, 7zFormat and
the RAR 5.0 technote.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import sys
import zlib
from array import array
from typing import Iterator

from . import aes

#: How often a key may be hashed, as a power of two: 7-Zip and WinRAR go no
#: further.
MOST_POWER = 24
_PIECE = 1 << 20

_CRC = tuple(zlib.crc32(bytes([n]), 0xFFFFFFFF) ^ 0xFFFFFFFF for n in range(256))
_STREAM = bytes(((n << 2 | 2) * (n << 2 | 3) >> 8) & 0xFF for n in range(1 << 14))


class Traditional:
    """ZIP's first cipher, one byte at a time, for each one goes into the next."""

    def __init__(self, password: bytes):
        self._keys = (0x12345678, 0x23456789, 0x34567890)
        a, b, c = self._keys
        for byte in password:
            a = _CRC[(a ^ byte) & 255] ^ a >> 8
            b = (b + (a & 255)) * 134775813 + 1 & 0xFFFFFFFF
            c = _CRC[(c ^ b >> 24) & 255] ^ c >> 8
        self._keys = a, b, c

    def decrypted(self, data: bytes) -> bytes:
        a, b, c = self._keys
        table, stream, out = _CRC, _STREAM, bytearray(data)
        for n, byte in enumerate(data):
            byte ^= stream[(c & 0xFFFF) >> 2]
            out[n] = byte
            a = table[(a ^ byte) & 255] ^ a >> 8
            b = (b + (a & 255)) * 134775813 + 1 & 0xFFFFFFFF
            c = table[(c ^ b >> 24) & 255] ^ c >> 8
        self._keys = a, b, c
        return bytes(out)


def zip_keys(password: bytes, salt: bytes, size: int) -> tuple[bytes, bytes, bytes]:
    """(the key, the key of the check, two bytes that tell a wrong password)
    of WinZip's AES."""
    made = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * size + 2)
    return made[:size], made[size:2 * size], made[2 * size:]


def counted(key: bytes, data: bytes) -> bytes:
    """AES in counter mode as WinZip has it, counting from one, low byte first."""
    out = []
    for at in range(0, len(data), _PIECE):
        piece = data[at:at + _PIECE]
        blocks = (len(piece) + 15) // 16
        numbers = array("Q", bytes(16 * blocks))
        first = at // 16 + 1
        numbers[::2] = array("Q", range(first, first + blocks))
        if sys.byteorder == "big":
            numbers.byteswap()
        out.append(aes.xor(piece, aes.encrypted(key, numbers.tobytes())))
    return b"".join(out)


def checked(key: bytes, data: bytes, code: bytes) -> bool:
    return hmac.new(key, data, "sha1").digest()[:len(code)] == code


def _numbered(front: bytes, width: int, count: int) -> Iterator[bytearray]:
    """`front` and a number of `width` bytes, again and again, `count` of them,
    in strings of up to 65,536."""
    unit = len(front) + width
    many = min(count, 65536)
    block = bytearray((front + bytes(width)) * many)
    low = bytes(range(256))
    block[len(front)::unit] = (low * (many // 256 + 1))[:many]
    block[len(front) + 1::unit] = b"".join(bytes([n]) * 256 for n in range((many + 255) // 256))[:many]
    for high in range((count + 65535) // 65536):
        for n in range(2, width):
            block[len(front) + n::unit] = bytes([high >> 8 * (n - 2) & 255]) * many
        yield block


def seven_key(password: str, salt: bytes, power: int) -> bytes:
    """The key of a 7z."""
    raw = password.encode("utf-16-le", "surrogatepass")
    if power == 63:
        return (salt + raw)[:32].ljust(32, b"\0")
    digest = hashlib.sha256()
    for block in _numbered(salt + raw, 8, 1 << power):
        digest.update(block)
    return digest.digest()


def rar3_key(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """(the key, where the chain begins) of RAR 3 and 4."""
    front = password.encode("utf-16-le", "surrogatepass") + salt
    unit = len(front) + 3
    digest, start = hashlib.sha1(), bytearray()
    for block in _numbered(front, 3, 1 << 18):
        for at in range(0, 65536, 16384):
            view = memoryview(block)[at * unit:(at + 16384) * unit]
            digest.update(view[:unit])
            start.append(digest.digest()[19])
            digest.update(view[unit:])
            view.release()
    made = digest.digest()
    return b"".join(made[n:n + 4][::-1] for n in range(0, 16, 4)), bytes(start)


def rar5_check(password: str, salt: bytes, power: int) -> bytes:
    """What tells a wrong password, without the key itself."""
    made = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8", "surrogatepass"), salt, (1 << power) + 32)
    return bytes(made[n] ^ made[n + 8] ^ made[n + 16] ^ made[n + 24] for n in range(8))


def rar5_key(password: str, salt: bytes, power: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8", "surrogatepass"), salt, 1 << power)


def rar5_sums(password: str, salt: bytes, power: int) -> bytes:
    """The key that checksums are mixed with, which would otherwise say what
    is in the archive."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8", "surrogatepass"), salt, (1 << power) + 16)


def mixed_crc(key: bytes, crc: int) -> int:
    made = hmac.new(key, struct.pack("<I", crc), "sha256").digest()
    out = 0
    for word in struct.unpack("<8I", made):
        out ^= word
    return out


def chained(key: bytes, start: bytes, pieces: Iterator[bytes]) -> Iterator[bytes]:
    """Pieces of any length, decrypted in order (CBC). What is not a whole block
    at the end is left out."""
    held = b""
    for piece in pieces:
        held += piece
        whole = len(held) & ~15
        if whole:
            yield aes.chained(key, start, held[:whole])
            start, held = held[whole - 16:whole], held[whole:]
