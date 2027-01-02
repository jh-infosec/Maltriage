"""
AES in plain Python.

Block by block that is some 100 KB a second. Here every block goes through at
once: the first bytes of all of them are one string, the second bytes another,
sixteen in all, and each step of the cipher is a look-up or an exclusive or on
whole strings, which Python does in C. That is several megabytes a second, and
needs nothing installed.

After FIPS 197. Not for keeping secrets: it takes no care of what its timing
gives away, and the keys here are ones everybody knows.
"""

from __future__ import annotations


def _doubled(x: int) -> int:
    return (x << 1) ^ (0x11B if x & 0x80 else 0)


def _times(x: int, by: int) -> int:
    out = 0
    while by:
        out ^= x if by & 1 else 0
        x, by = _doubled(x), by >> 1
    return out


def _boxes() -> tuple[bytes, bytes]:
    box, back = bytearray(256), bytearray(256)
    p = q = 1
    while True:
        p ^= _doubled(p)                    # p goes through all numbers, times three
        q ^= q << 1                         # and q through what each times is one
        q ^= q << 2
        q ^= q << 4
        q = (q ^ (0x09 if q & 0x80 else 0)) & 0xFF
        x = q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)
        box[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    box[0] = 0x63
    for n, value in enumerate(box):
        back[value] = n
    return bytes(box), bytes(back)


_BOX, _BACK = _boxes()
#: Of the numbers a column is mixed by, what each makes of every byte.
_BY = {n: bytes(_times(x, n) for x in range(256)) for n in (9, 11, 13, 14)}
_DOUBLE = bytes(_doubled(x) for x in range(256))
#: Where each byte of a block was before its row was moved, and the other way.
_MOVED = tuple((n - 4 * (n % 4)) % 16 for n in range(16))
_MOVE = tuple((n + 4 * (n % 4)) % 16 for n in range(16))


def _round_keys(key: bytes) -> list[bytes]:
    size = len(key) // 4
    words = [key[n:n + 4] for n in range(0, len(key), 4)]
    turn = 1
    for n in range(size, 4 * (size + 7)):
        word = words[-1]
        if n % size == 0:
            word = (word[1:] + word[:1]).translate(_BOX)
            word = bytes([word[0] ^ turn]) + word[1:]
            turn = _doubled(turn) & 0xFF
        elif size > 6 and n % size == 4:
            word = word.translate(_BOX)
        words.append(bytes(a ^ b for a, b in zip(word, words[n - size])))
    return [b"".join(words[n:n + 4]) for n in range(0, len(words), 4)]


def xor(a: bytes, b: bytes) -> bytes:
    size = min(len(a), len(b))
    return (int.from_bytes(a[:size], "little") ^ int.from_bytes(b[:size], "little")).to_bytes(size, "little")


def decrypted(key: bytes, data: bytes) -> bytes:
    """Each block of `data` by itself (ECB). What is not a whole block at the
    end is left out."""
    if len(key) not in (16, 24, 32):
        raise ValueError(f"a key of {len(key)} bytes")
    count = len(data) // 16
    if not count:
        return b""
    keys = _round_keys(key)
    columns = [data[n:count * 16:16] for n in range(16)]
    same = [bytes(range(256))] * 16
    first = keys[-1]
    # The key is added in the same look-up as the one that comes after it.
    columns = [column.translate(bytes(x ^ k for x in same[0])) for column, k in zip(columns, first)]
    for number in range(len(keys) - 2, -1, -1):
        added = [bytes(x ^ k for x in _BACK) for k in keys[number]]
        columns = [columns[_MOVED[n]].translate(added[n]) for n in range(16)]
        if not number:
            break
        mixed = []
        for at in range(0, 16, 4):
            four = columns[at:at + 4]
            made = [{by: int.from_bytes(column.translate(table), "little") for by, table in _BY.items()}
                    for column in four]
            for n in range(4):
                mixed.append((made[n][14] ^ made[(n + 1) % 4][11] ^ made[(n + 2) % 4][13]
                              ^ made[(n + 3) % 4][9]).to_bytes(count, "little"))
        columns = mixed
    out = bytearray(count * 16)
    for n, column in enumerate(columns):
        out[n::16] = column
    return bytes(out)


def encrypted(key: bytes, data: bytes) -> bytes:
    """The other way round, for what is mixed with encrypted numbers."""
    if len(key) not in (16, 24, 32):
        raise ValueError(f"a key of {len(key)} bytes")
    count = len(data) // 16
    if not count:
        return b""
    keys = _round_keys(key)
    added = keys[0]
    columns = [data[n:count * 16:16] for n in range(16)]
    for number in range(1, len(keys)):
        # The key before, the box and the row, in one look-up; once as it is and
        # once doubled.
        boxed = [bytes(_BOX[x ^ k] for x in range(256)) for k in added]
        rows = [(columns[_MOVE[n]], boxed[_MOVE[n]]) for n in range(16)]
        added = keys[number]
        if number == len(keys) - 1:
            columns = [column.translate(bytes(x ^ k for x in table)) for (column, table), k in zip(rows, added)]
            break
        once = [int.from_bytes(column.translate(table), "little") for column, table in rows]
        twice = [int.from_bytes(column.translate(bytes(_DOUBLE[x] for x in table)), "little") for column, table in rows]
        mixed = []
        for n in range(16):
            at = n & ~3
            b, c, d = (at + (n + k) % 4 for k in (1, 2, 3))
            mixed.append((twice[n] ^ twice[b] ^ once[b] ^ once[c] ^ once[d]).to_bytes(count, "little"))
        columns = mixed
    out = bytearray(count * 16)
    for n, column in enumerate(columns):
        out[n::16] = column
    return bytes(out)


def chained(key: bytes, start: bytes, data: bytes) -> bytes:
    """The same with each block mixed into the next (CBC)."""
    return xor(decrypted(key, data), start + data)
