"""
PPMd, variant H: what RAR 3 and 4 pack text with, and a method 7z has.

The method guesses each byte from the few before it. It keeps, for every run
of bytes it has met, how often each byte followed, and the packed data only
says which guess was right. So the unpacker has to build the very same model,
down to when its memory is full and it starts again, or every byte after that
is wrong. That is why the memory is laid out here as the format's own is, in
units of twelve bytes with lists of free ones: which units are free decides
when the model starts again.

A unit is two slots of six bytes. A slot is a state: a byte, how often it was
seen, and what follows it. A context takes both slots of one unit:

  first slot     its only state, or where its states are, and in `_number`
                 how many states it has
  second slot    the context one byte shorter, and in `_number` the sum of
                 how often its states were seen

What follows a state is 0 for nothing yet, a slot number for a context, and a
negative number for a place in the text that was already read.

Written from the public description of the method and from 7-Zip's `Ppmd7.c`,
which its author placed in the public domain. Plain Python, so slow: a few
hundred KB a second.
"""

from __future__ import annotations

import mmap
from array import array
from typing import Any, Callable

_MAX_FREQ = 124
_BIN_SCALE = 1 << 14
_INDEXES = 38
#: A model larger than this is mapped, so that only what is used takes memory.
_SMALL = 32 << 20
#: The largest the format can ask for in RAR (a byte, in MiB, and one more).
MOST_MEMORY = 256 << 20

_BIN_ESCAPES = (0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051)
_EXPECTED_ESCAPE = (25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2)

# Units in a block of each size, and the size a number of units needs.
_UNITS: list[int] = []
_INDEX = [0]
for _i in range(_INDEXES):
    _INDEX += [_i] * (4 if _i >= 12 else (_i >> 2) + 1)
    _UNITS.append(len(_INDEX) - 1)

_BINARY_BY_STATES = [0, 0, 2] + [4] * 9 + [6] * 245         # by number of states
_HIGH = [0] * 0x40 + [8] * 0xC0


def _by_unmasked() -> list[int]:
    out, group, left = [0, 0, 1, 2], 3, 1
    while len(out) < 257:
        out.append(group)
        left -= 1
        if not left:
            group += 1
            left = group - 2
    return out


_BY_UNMASKED = _by_unmasked()                               # by number of states


class Broken(ValueError):
    """The packed data asks for something the method cannot do."""


def _numbers(code: str, count: int, small: bool) -> Any:
    if small:
        return array(code, [0]) * count
    size = array(code).itemsize
    return memoryview(mmap.mmap(-1, count * size)).cast(code)


class Model:
    """The model, and the range decoder that feeds it.

    `take` gives the next byte of the packed data. `carryless` is RAR's range
    coder; 7z has another, which begins with a byte that is 0.
    """

    def __init__(self) -> None:
        self._size = 0
        self._order = 0

    def ready(self) -> bool:
        return self._order > 0

    # ------------------------------------------------------------ the coder

    def begin(self, take: Callable[[], int], carryless: bool) -> None:
        self._take, self._carryless = take, carryless
        if not carryless and take():
            raise Broken("PPMd data that does not begin with 0")
        self._low, self._range = 0, 0xFFFFFFFF
        self._code = take() << 24 | take() << 16 | take() << 8 | take()

    def _normalise(self) -> None:
        low, wide, code, take = self._low, self._range, self._code, self._take
        if self._carryless:
            while True:
                if (low ^ (low + wide) & 0xFFFFFFFF) >= 0x1000000:
                    if wide >= 0x8000:
                        break
                    wide = -low & 0x7FFF
                code = (code << 8 | take()) & 0xFFFFFFFF
                wide = wide << 8 & 0xFFFFFFFF
                low = low << 8 & 0xFFFFFFFF
        else:
            while wide < 0x1000000:
                if not wide:
                    raise Broken("PPMd data that cannot be")
                code = (code << 8 | take()) & 0xFFFFFFFF
                wide = wide << 8 & 0xFFFFFFFF
        self._low, self._range, self._code = low, wide, code

    # ----------------------------------------------------------- the memory

    def start(self, order: int, memory: int) -> None:
        """A new model of `order`, in `memory` bytes."""
        if not 2 <= order <= 64 or not 2048 <= memory <= MOST_MEMORY:
            raise Broken("PPMd settings the format does not have")
        self._order = order
        if memory != self._size:
            # Slot 0 is never used, so that 0 can say "nothing".
            units = memory // 12 + 1
            small = memory <= _SMALL
            self._symbol = _numbers("B", units * 2 + 2, small)
            self._freq = _numbers("B", units * 2 + 2, small)
            self._next = _numbers("i", units * 2 + 2, small)
            self._number = _numbers("H", units * 2 + 2, small)
            # The text and the units share the memory from its two ends.
            self._text = bytearray()
            self._size, self._top = memory, units * 2
        self._restart()

    def _restart(self) -> None:
        self._free: list[list[int]] = [[] for _ in range(_INDEXES)]
        self._text.clear()
        self._text.append(0)        # so that no place in it is 0
        self._high = self._top
        self._low_unit = self._units_start = self._top - self._size // 8 // 12 * 7 * 2
        # How many bytes of text there is room for, before the units begin.
        self._gap = self._size - self._size // 8 // 12 * 7 * 12
        self._until_glue = 0
        self._fall = self._order
        self._run = self._first_run = -min(self._order, 12) - 1
        self._success = 0
        self._high_bits = 0
        self._first_escape = 0
        self._high -= 2
        root = self._least = self._most = self._high
        states = self._low_unit
        self._low_unit += 256
        self._next[root], self._next[root + 1] = states, 0
        self._number[root], self._number[root + 1] = 256, 257
        for symbol in range(256):
            self._symbol[states + symbol] = symbol
            self._freq[states + symbol] = 1
            self._next[states + symbol] = 0
        self._found = states
        self._binary = [[_BIN_SCALE - _BIN_ESCAPES[k & 7] // (i + 2) for k in range(64)]
                        for i in range(128)]
        # What an escape costs: sum, shift, count.
        self._escapes = [[[(5 * i + 10) << 3, 3, 4] for _ in range(16)] for i in range(25)]
        self._no_escape = [0, 7, 64]

    def _split(self, at: int, have: int, want: int) -> None:
        """Give back what is left of a block that was larger than needed."""
        units = _UNITS[have] - _UNITS[want]
        at += _UNITS[want] * 2
        index = _INDEX[units]
        if _UNITS[index] != units:
            index -= 1
            first = _UNITS[index]
            self._free[units - first - 1].append(at + first * 2)
        self._free[index].append(at)

    def _glue(self) -> None:
        """Join free blocks that lie beside each other."""
        self._until_glue = 255
        order: dict[int, int] = {}
        for index, blocks in enumerate(self._free):
            for at in reversed(blocks):
                order[at] = _UNITS[index]
            blocks.clear()
        # The last one put in the list is the first looked at.
        for at in reversed(list(order)):
            units = order.get(at)
            if units is None:
                continue
            while True:
                more = order.get(at + units * 2)
                if more is None or units + more >= 0x10000:
                    break
                del order[at + units * 2]
                units += more
            order[at] = units
        for at in reversed(list(order)):
            units = order[at]
            while units > 128:
                self._free[_INDEXES - 1].append(at)
                units -= 128
                at += 256
            index = _INDEX[units]
            if _UNITS[index] != units:
                index -= 1
                first = _UNITS[index]
                self._free[units - first - 1].append(at + first * 2)
            self._free[index].append(at)

    def _allocate(self, index: int) -> int:
        if self._free[index]:
            return self._free[index].pop()
        slots = _UNITS[index] * 2
        if slots <= self._high - self._low_unit:
            at = self._low_unit
            self._low_unit += slots
            return at
        return self._allocate_rare(index)

    def _allocate_rare(self, index: int) -> int:
        """0 when there is no room, and the model has to start again."""
        if not self._until_glue:
            self._glue()
            if self._free[index]:
                return self._free[index].pop()
        for larger in range(index + 1, _INDEXES):
            if self._free[larger]:
                at = self._free[larger].pop()
                self._split(at, larger, index)
                return at
        self._until_glue -= 1
        needed = _UNITS[index] * 12
        if self._gap - (len(self._text) - 1) > needed:
            self._gap -= needed
            self._units_start -= _UNITS[index] * 2
            return self._units_start
        return 0

    # ------------------------------------------------------------ the model

    def _successors(self, skip: bool) -> int:
        symbols, following, number = self._symbol, self._next, self._number
        found = self._found
        symbol, branch, context = symbols[found], following[found], self._least
        waiting = [] if skip else [found]
        while following[context + 1]:
            context = following[context + 1]
            if number[context] != 1:
                state = following[context]
                while symbols[state] != symbol:
                    state += 1
            else:
                state = context
            if following[state] != branch:
                context = following[state]
                if not waiting:
                    return context
                break
            waiting.append(state)
        if branch >= 0 or -branch >= len(self._text) or context <= 0:
            raise Broken("PPMd data that cannot be")
        up = self._text[-branch]
        if number[context] == 1:
            freq = self._freq[context]
        else:
            state = following[context]
            last = state + number[context]
            while symbols[state] != up:
                state += 1
                if state >= last:
                    raise Broken("PPMd data that cannot be")
            seen = self._freq[state] - 1
            others = number[context + 1] - number[context] - seen
            if 2 * seen <= others:
                freq = 1 + (5 * seen > others)
            else:
                freq = 1 + (2 * seen + 3 * others - 1) // (2 * others) if others else 1
        while waiting:
            if self._high != self._low_unit:
                self._high -= 2
                child = self._high
            else:
                child = self._free[0].pop() if self._free[0] else self._allocate_rare(0)
                if not child:
                    return 0
            number[child] = 1
            symbols[child], self._freq[child], following[child] = up, freq & 0xFF, branch - 1
            following[child + 1] = context
            following[waiting.pop()] = context = child
        return context

    def _update(self) -> None:
        symbols, freqs, following, number = self._symbol, self._freq, self._next, self._number
        found, least = self._found, self._least
        symbol, freq = symbols[found], freqs[found]
        then = following[found]
        if freq < _MAX_FREQ // 4 and following[least + 1]:
            context = following[least + 1]
            if number[context] == 1:
                if freqs[context] < 32:
                    freqs[context] += 1
            else:
                state = following[context]
                if symbols[state] != symbol:
                    state += 1
                    while symbols[state] != symbol:
                        state += 1
                    if freqs[state] >= freqs[state - 1]:
                        self._swap(state)
                        state -= 1
                if freqs[state] < _MAX_FREQ - 9:
                    freqs[state] += 2
                    number[context + 1] = number[context + 1] + 2 & 0xFFFF

        if not self._fall:
            context = self._successors(True)
            if not context:
                self._restart()
                return
            self._least = self._most = following[found] = context
            return

        text = self._text
        text.append(symbol)
        successor = -len(text)
        if len(text) - 1 >= self._gap:
            self._restart()
            return
        if then:
            if then < 0:
                then = self._successors(False)
                if not then:
                    self._restart()
                    return
            self._fall -= 1
            if not self._fall:
                successor = then
                if self._most != least:
                    text.pop()
        else:
            following[found] = successor
            then = least

        states = number[least]
        # A context with one state keeps that where the sum would be.
        total = number[least + 1] if states != 1 else symbols[least] | freqs[least] << 8
        others = total - states - (freq - 1)
        context = self._most
        while context != least:
            has = number[context]
            if has != 1:
                if not has & 1:
                    index = _INDEX[has >> 1]
                    if index != _INDEX[(has >> 1) + 1]:
                        new = self._allocate(index + 1)
                        if not new:
                            self._restart()
                            return
                        old = following[context]
                        symbols[new:new + has] = symbols[old:old + has]
                        freqs[new:new + has] = freqs[old:old + has]
                        following[new:new + has] = following[old:old + has]
                        self._free[index].append(old)
                        following[context] = new
                total = number[context + 1]
                total += (2 * has < states) + 2 * (4 * has <= states and total <= 8 * has)
            else:
                new = self._allocate(0)
                if not new:
                    self._restart()
                    return
                symbols[new], following[new] = symbols[context], following[context]
                before = freqs[context]
                before = before * 2 if before < _MAX_FREQ // 4 - 1 else _MAX_FREQ - 4
                freqs[new] = before
                following[context] = new
                total = before + self._first_escape + (states > 3)
            scaled = 2 * freq * (total + 6)
            whole = others + total
            if scaled < 6 * whole:
                scaled = 1 + (scaled > whole) + (scaled >= 4 * whole)
                total += 3
            else:
                scaled = 4 + (scaled >= 9 * whole) + (scaled >= 12 * whole) + (scaled >= 15 * whole)
                total += scaled
            number[context + 1] = total & 0xFFFF
            state = following[context] + has
            symbols[state], freqs[state], following[state] = symbol, scaled, successor
            number[context] = has + 1
            context = following[context + 1]
        self._most = self._least = then

    def _swap(self, state: int) -> None:
        for held in (self._symbol, self._freq, self._next):
            held[state], held[state - 1] = held[state - 1], held[state]

    def _rescale(self) -> None:
        number, least = self._number, self._least
        count, first = number[least], self._next[least]
        states = [[self._freq[at], self._symbol[at], self._next[at]]
                  for at in range(first, first + count)]
        states.insert(0, states.pop(self._found - first))
        adder = self._fall != 0
        escape = number[least + 1] - states[0][0]
        states[0][0] = states[0][0] + 4 + adder >> 1
        for state in states[1:]:
            escape -= state[0]
            state[0] = state[0] + adder >> 1
        total = sum(state[0] for state in states)
        # Most seen first, and those seen as often in the order they were.
        states.sort(key=lambda state: -state[0])
        gone = sum(not state[0] for state in states)
        if gone:
            escape += gone
            del states[count - gone:]
            if len(states) == 1:
                freq, symbol, then = states[0]
                while True:
                    freq -= freq >> 1
                    escape >>= 1
                    if escape <= 1:
                        break
                self._free[_INDEX[count + 1 >> 1]].append(first)
                number[least] = 1
                self._symbol[least], self._freq[least], self._next[least] = symbol, freq, then
                self._found = least
                return
            had, need = _INDEX[count + 1 >> 1], _INDEX[len(states) + 1 >> 1]
            if had != need:
                if self._free[need]:
                    new = self._free[need].pop()
                    self._free[had].append(first)
                    first = new
                else:
                    self._split(first, had, need)
                self._next[least] = first
            number[least] = len(states)
        for at, (freq, symbol, then) in enumerate(states, first):
            self._freq[at], self._symbol[at], self._next[at] = freq, symbol, then
        number[least + 1] = total + escape - (escape >> 1) & 0xFFFF
        self._found = first

    def symbol(self) -> int:
        """The next byte, or -1 for the end the data gives."""
        symbols, freqs, following, number = self._symbol, self._freq, self._next, self._number
        least = self._least
        states = number[least]
        if states != 1:
            total = number[least + 1]
            if not total:
                raise Broken("PPMd data that cannot be")
            wide = self._range // total
            count = (self._code - self._low & 0xFFFFFFFF) // wide if wide else total
            state = following[least]
            freq = freqs[state]
            if count < freq:
                self._range = wide * freq
                if self._range < 0x1000000:
                    self._normalise()
                self._found = state
                symbol = symbols[state]
                self._success = 2 * freq > total
                self._run += self._success
                number[least + 1] = total + 4 & 0xFFFF
                freqs[state] = freq + 4
                if freq + 4 > _MAX_FREQ:
                    self._rescale()
                then = following[self._found]
                if not self._fall and then > 0:
                    self._least = self._most = then
                else:
                    self._update()
                return symbol
            self._success = 0
            last = state + states
            reached = freq
            state += 1
            while state < last:
                freq = freqs[state]
                reached += freq
                if reached > count:
                    self._decode(wide, reached - freq, freq)
                    symbol = symbols[state]
                    freqs[state] = freq + 4
                    number[least + 1] = total + 4 & 0xFFFF
                    if freq + 4 > freqs[state - 1]:
                        self._swap(state)
                        state -= 1
                        self._found = state
                        if freq + 4 > _MAX_FREQ:
                            self._rescale()
                    else:
                        self._found = state
                    then = following[self._found]
                    if not self._fall and then > 0:
                        self._least = self._most = then
                    else:
                        self._update()
                    return symbol
                state += 1
            if count >= total:
                raise Broken("PPMd data that cannot be")
            self._high_bits = _HIGH[symbols[self._found]]
            self._decode(wide, reached, total - reached)
            masked = set(symbols[following[least]:last])
        else:
            symbol, freq = symbols[least], freqs[least]
            self._high_bits = high = _HIGH[symbols[self._found]]
            row = self._binary[freq - 1]
            column = (self._success + _BINARY_BY_STATES[number[following[least + 1]]] + high
                      + 2 * _HIGH[symbol] + (32 if self._run < 0 else 0))
            chance = row[column]
            wide = self._range >> 14
            split = wide * chance
            if (self._code - self._low & 0xFFFFFFFF) < split:
                self._range = split
                if split < 0x1000000:
                    self._normalise()
                row[column] = chance + 128 - (chance + 32 >> 7)
                self._found = least
                if freq < 128:
                    freqs[least] = freq + 1
                self._success = 1
                self._run += 1
                then = following[least]
                if not self._fall and then > 0:
                    self._least = self._most = then
                else:
                    self._update()
                return symbol
            if self._carryless:
                self._decode(wide, chance, _BIN_SCALE - chance)
            else:       # 7z leaves what the division dropped with this side
                self._code -= split
                self._range -= split
                if self._range < 0x1000000:
                    self._normalise()
            row[column] = chance = chance - (chance + 32 >> 7)
            self._first_escape = _EXPECTED_ESCAPE[chance >> 10]
            self._success = 0
            masked = {symbol}

        while True:
            hidden = number[least]
            while True:
                least = following[least + 1]
                if not least:
                    return -1
                self._fall += 1
                self._least = least
                states = number[least]
                if states != hidden:
                    break
            first = following[least]
            seen = [at for at in range(first, first + states) if symbols[at] not in masked]
            shown = states - hidden
            if len(seen) != shown:
                raise Broken("PPMd data that cannot be")
            reached = 0
            for at in seen:
                reached += freqs[at]
            if states != 256:
                shorter = following[least + 1]
                escape = self._escapes[_BY_UNMASKED[shown]][
                    (shown < number[shorter] - states) + 2 * (number[least + 1] < 11 * states)
                    + 4 * (hidden > shown) + self._high_bits]
                share = escape[0] >> escape[1]
                escape[0] = escape[0] - share & 0xFFFF
                total = reached + (share or 1)
            else:
                escape = self._no_escape
                total = reached + 1
            wide = self._range // total
            count = (self._code - self._low & 0xFFFFFFFF) // wide if wide else total
            if count < reached:
                reached = 0
                for state in seen:
                    freq = freqs[state]
                    reached += freq
                    if reached > count:
                        break
                self._decode(wide, reached - freq, freq)
                if escape[1] < 7:
                    escape[2] -= 1
                    if not escape[2]:
                        escape[0] = escape[0] << 1 & 0xFFFF
                        escape[2] = 3 << escape[1] & 0xFF
                        escape[1] += 1
                self._found = state
                symbol = symbols[state]
                number[least + 1] = number[least + 1] + 4 & 0xFFFF
                freqs[state] = freq + 4
                if freq + 4 > _MAX_FREQ:
                    self._rescale()
                self._run = self._first_run
                self._update()
                return symbol
            if count >= total:
                raise Broken("PPMd data that cannot be")
            self._decode(wide, reached, total - reached)
            escape[0] = escape[0] + total & 0xFFFF
            masked.update([symbols[at] for at in seen])

    def _decode(self, wide: int, start: int, size: int) -> None:
        if self._carryless:
            self._low = self._low + start * wide & 0xFFFFFFFF
        else:
            self._code -= start * wide
        self._range = wide * size
        if self._range < 0x1000000:
            self._normalise()
