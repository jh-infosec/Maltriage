"""
Office files that are encrypted and that Office opens without asking.

Excel tries a password of its own on every encrypted workbook, `VelvetSweatshop`,
and PowerPoint has one as well. So a file encrypted with it opens like any other,
and is noise to whatever does not know: the usual way to send a workbook with an
exploit past a scanner. Excel uses it too, for workbooks whose structure is
protected, so that a file is like this says little, and what is in it says the
rest. It is decrypted here and analysed (v0.7.53).

No other password is tried. The ways of encrypting are those of MS-OFFCRYPTO:

  a package (.xlsx, .docx, .pptx)   "standard", AES by a key from SHA-1, and
                                    "agile", which says in XML what it uses
  a workbook (.xls)                 XOR, RC4 by MD5, RC4 by SHA-1

Checked against msoffcrypto-tool. Not read: encryption by certificate, ciphers
other than AES in a package, and presentations of before 2007.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import re
import struct
from typing import Callable

from . import aes
from .passwords import Finder

EXCEL, POWERPOINT = "VelvetSweatshop", "/01Hannes Ruescher/01"
#: What XOR makes of Excel's, worked out beforehand: the key and the check in
#: the file, and what each byte is mixed with.
_XOR_KEY, _XOR_CHECK = 0xB359, 0x9A0A
_XOR_ARRAY = bytes.fromhex("876b9ae21ee305621e699660986e9404")
#: Rounds of hashing a file may ask for. Office writes 100,000 at most.
_MOST_ROUNDS = 1_000_000
_HASHES = {"sha1": "sha1", "sha256": "sha256", "sha384": "sha384", "sha512": "sha512", "md5": "md5"}


class NotOpened(ValueError):
    """Why a file stays shut, other than for its password."""


def _rounds(name: str, start: bytes, count: int) -> bytes:
    made, new, pack = start, getattr(hashlib, name), struct.Struct("<I").pack
    for n in range(count):
        made = new(pack(n) + made).digest()
    return made


def _sized(value: bytes, size: int, fill: bytes = b"\x36") -> bytes:
    return value[:size].ljust(size, fill)


# A package.


def _standard(info: bytes, body: bytes, password: bytes) -> bytes | None:
    header_size = struct.unpack_from("<I", info, 8)[0]
    _, _, cipher, _, bits = struct.unpack_from("<IIIII", info, 12)
    if cipher not in (0, 0x660E, 0x660F, 0x6610):
        raise NotOpened(f"it uses a cipher that is not read (0x{cipher:04x})")
    bits = bits or 128
    at = 12 + header_size
    salt_size = struct.unpack_from("<I", info, at)[0]
    if bits not in (128, 192, 256) or salt_size != 16 or len(info) < at + 72:
        raise NotOpened("its description of how it is encrypted does not hold")
    salt, check, = info[at + 4:at + 20], info[at + 20:at + 36]
    check_hash = info[at + 40:at + 72]
    made = _rounds("sha1", hashlib.sha1(salt + password).digest(), 50_000)
    made = hashlib.sha1(made + bytes(4)).digest()
    inner = [hashlib.sha1(aes.xor(bytes([fill]) * 64, made.ljust(64, b"\0"))).digest() for fill in (0x36, 0x5C)]
    key = b"".join(inner)[:bits // 8]
    if hashlib.sha1(aes.decrypted(key, check)).digest() != aes.decrypted(key, check_hash)[:20]:
        return None
    size = struct.unpack_from("<Q", body)[0]
    return aes.decrypted(key, body[8:8 + (size + 15 & ~15)])[:size]


_ELEMENT = re.compile(r"<(?:\w+:)?(keyData|encryptedKey)\b([^>]*)>")
_ATTRIBUTE = re.compile(r"""(\w+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


def _agile(info: bytes, body: bytes, password: bytes) -> bytes | None:
    found: dict[str, dict[str, str]] = {}
    for name, raw in _ELEMENT.findall(info[8:].decode("utf-8", "replace")):
        found.setdefault(name, {k: html.unescape(a or b) for k, a, b in _ATTRIBUTE.findall(raw)})
    if len(found) != 2:
        raise NotOpened("it is not encrypted with a password")
    data, lock = found["keyData"], found["encryptedKey"]
    for used in (data, lock):
        if used.get("cipherAlgorithm") != "AES" or used.get("cipherChaining", "ChainingModeCBC") != "ChainingModeCBC":
            raise NotOpened("it uses a cipher that is not read")
    try:
        value = lambda where, name: base64.b64decode(where[name], validate=False)
        lock_hash, data_hash = (_HASHES[used["hashAlgorithm"].lower().replace("-", "")] for used in (lock, data))
        rounds, bits, block = int(lock["spinCount"]), int(lock["keyBits"]), int(data["blockSize"])
        salt, data_salt = value(lock, "saltValue"), value(data, "saltValue")
        sealed = [value(lock, name) for name in ("encryptedVerifierHashInput", "encryptedVerifierHashValue",
                                                 "encryptedKeyValue")]
        size_of_key = int(data["keyBits"]) // 8
    except (KeyError, ValueError, binascii.Error):
        raise NotOpened("its description of how it is encrypted does not hold") from None
    if not 0 <= rounds <= _MOST_ROUNDS:
        raise NotOpened(f"it asks for {rounds} rounds of hashing")
    if bits not in (128, 192, 256) or size_of_key not in (16, 24, 32) or block != 16:
        raise NotOpened("its description of how it is encrypted does not hold")
    made = _rounds(lock_hash, hashlib.new(lock_hash, salt + password).digest(), rounds)
    start = _sized(salt, 16)
    check, check_hash, key = (
        aes.chained(_sized(hashlib.new(lock_hash, made + bytes.fromhex(use)).digest(), bits // 8), start, text)
        for use, text in zip(("fea7d2763b4b9e79", "d7aa0f6d3061344e", "146e0be7abacd0d6"), sealed))
    expected = hashlib.new(lock_hash, check[:len(salt)]).digest()
    if check_hash[:len(expected)] != expected:
        return None
    size = struct.unpack_from("<Q", body)[0]
    packed = body[8:8 + (size + 15 & ~15)]
    packed = packed[:len(packed) & ~15]
    # Each 4 KiB are chained by themselves, from a start of their own.
    before = bytearray(b"\0" * 16 + packed)
    for n, at in enumerate(range(0, len(packed), 4096)):
        before[at:at + 16] = _sized(hashlib.new(data_hash, data_salt + struct.pack("<I", n)).digest(), 16)
    # What was put over the last block of the segment before is not needed.
    return aes.xor(aes.decrypted(key[:size_of_key], packed), bytes(before))[:size]


def package(info: bytes, body: bytes, finder: Finder | None = None) -> bytes | None:
    """The document in an `EncryptedPackage`, or `None` when it has another
    password. `info` is the `EncryptionInfo` beside it."""
    if len(info) < 32 or len(body) < 24:
        raise NotOpened("what it is encrypted with is cut off")
    major, minor = struct.unpack_from("<HH", info)
    how: Callable[[bytes, bytes, bytes], bytes | None]
    if (major, minor) == (4, 4):
        how = _agile
    elif major in (2, 3, 4) and minor == 2:
        how = _standard
    else:
        raise NotOpened(f"it is encrypted in a way that is not read ({major}.{minor})")
    for password in (EXCEL, POWERPOINT):
        try:
            opened = how(info, body, password.encode("utf-16-le"))
        except struct.error:
            raise NotOpened("its description of how it is encrypted does not hold") from None
        if opened is not None:
            return opened
    got: list[bytes] = []

    def opens(word: str) -> bool:
        opened = how(info, body, word.encode("utf-16-le", "surrogatepass"))
        if opened is not None:
            got.append(opened)
        return opened is not None
    return got[0] if finder is not None and finder.find(opens) is not None else None


# A workbook.


def _rc4(key: bytes, size: int) -> bytes:
    """`size` bytes of what RC4 mixes with."""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = j + state[i] + key[i % len(key)] & 255
        state[i], state[j] = state[j], state[i]
    out = bytearray(size)
    i = j = 0
    for n in range(size):
        i = i + 1 & 255
        a = state[i]
        j = j + a & 255
        b = state[i] = state[j]
        state[j] = a
        out[n] = state[a + b & 255]
    return bytes(out)


_BOF, _FILEPASS, _SHEET = 0x0809, 0x002F, 0x0085
#: Records that are never encrypted.
_PLAIN = frozenset((_BOF, _FILEPASS, 0x0194, 0x0195, 0x00E1, 0x0196, 0x0138))
#: What becomes of the one that says the workbook is encrypted: nothing, by a
#: number that no record has.
_NOTHING = 0x0FFE
_BLOCK = 1024


def _records(book: bytes):
    """(type, where what it holds starts, its size) of each."""
    at = 0
    while at + 4 <= len(book):
        kind, size = struct.unpack_from("<HH", book, at)
        yield kind, at + 4, min(size, len(book) - at - 4)
        at += 4 + size


def _key_maker(how: bytes, password: bytes) -> Callable[[int], bytes] | None:
    """What makes the key of each kilobyte, or `None` for another password."""
    major, minor = struct.unpack_from("<HH", how, 2)
    if (major, minor) == (1, 1):
        salt, check, check_hash = how[6:22], how[22:38], how[38:54]
        made = hashlib.md5((hashlib.md5(password).digest()[:5] + salt) * 16).digest()[:5]
        keys = lambda n: hashlib.md5(made + struct.pack("<I", n)).digest()
        digest = hashlib.md5
    elif major in (2, 3, 4) and minor == 2:
        header_size = struct.unpack_from("<I", how, 10)[0]
        cipher, bits = struct.unpack_from("<I4xI", how, 22)
        if cipher not in (0, 0x6801):
            raise NotOpened(f"it uses a cipher that is not read (0x{cipher:04x})")
        at = 14 + header_size
        salt, check, check_hash = how[at + 4:at + 20], how[at + 20:at + 36], how[at + 40:at + 60]
        size = (bits or 40) // 8
        if not 5 <= size <= 16:
            raise NotOpened("its description of how it is encrypted does not hold")
        first = hashlib.sha1(salt + password).digest()
        # One of 40 bits is filled up with zeros.
        keys = lambda n: hashlib.sha1(first + struct.pack("<I", n)).digest()[:size].ljust(16 if size == 5 else size, b"\0")
        digest = hashlib.sha1
    else:
        raise NotOpened(f"it is encrypted in a way that is not read ({major}.{minor})")
    if len(check) != 16 or len(check_hash) != digest().digest_size:
        raise NotOpened("what it is encrypted with is cut off")
    opened = aes.xor(check + check_hash, _rc4(keys(0), 16 + len(check_hash)))
    return keys if digest(opened[:16]).digest() == opened[16:] else None


def workbook(book: bytes, finder: Finder | None = None) -> bytes | None:
    """The `Workbook` stream as it would be without encryption, of the same
    size, or `None` when it has another password."""
    first = next(((at, size) for kind, at, size in _records(book[:65536]) if kind == _FILEPASS), None)
    if first is None or struct.unpack_from("<H", book, 4)[0] < 0x0600:
        raise NotOpened("it is encrypted as Excel 5 does it, which is not read")
    how = book[first[0]:first[0] + first[1]]
    if len(how) < 6:
        raise NotOpened("what it is encrypted with is cut off")
    out = bytearray(book)
    if struct.unpack_from("<H", how)[0] == 0:
        if struct.unpack_from("<HH", how, 2) != (_XOR_KEY, _XOR_CHECK):
            return None
        turned = bytes(x >> 5 | x << 3 & 0xFF for x in range(256))
        for kind, at, size in _records(book):
            start = at + (4 if kind == _SHEET else 0)
            if kind in _PLAIN or at + size <= start:
                continue
            shift = (start + (at + size - start) + (4 if kind == _SHEET else 0)) % 16
            mixed = (_XOR_ARRAY[shift:] + _XOR_ARRAY[:shift]) * (size // 16 + 1)
            out[start:at + size] = aes.xor(book[start:at + size], mixed).translate(turned)
    else:
        try:
            keys = _key_maker(how, EXCEL.encode("utf-16-le"))
            if keys is None and finder is not None:
                word = finder.find(lambda word: _key_maker(how, word.encode("utf-16-le", "surrogatepass")) is not None)
                keys = _key_maker(how, word.encode("utf-16-le", "surrogatepass")) if word is not None else None
        except struct.error:
            raise NotOpened("what it is encrypted with is cut off") from None
        if keys is None:
            return None
        # Every byte counts for where the key is, and not all are encrypted.
        mixed = b"".join(_rc4(keys(n), _BLOCK) for n in range(-(-len(book) // _BLOCK)))
        out[:] = aes.xor(book, mixed)
        for kind, at, size in _records(book):
            keep = at + size if kind in _PLAIN else at + min(4, size) if kind == _SHEET else at
            out[at - 4:keep] = book[at - 4:keep]
    struct.pack_into("<H", out, first[0] - 4, _NOTHING)
    return bytes(out)
