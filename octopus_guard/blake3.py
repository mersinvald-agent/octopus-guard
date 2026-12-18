"""Pure-Python BLAKE3 hash implementation (standard library only).

Implements the BLAKE3 cryptographic hash function (default 32-byte digest mode)
matching the official specification and Rust ``blake3::hash``.
"""

from __future__ import annotations

import struct

OUT_LEN = 32
BLOCK_LEN = 64
CHUNK_LEN = 1024

CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3

IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
MASK32 = 0xFFFFFFFF


def _rotr32(value: int, bits: int) -> int:
    return ((value >> bits) | ((value << (32 - bits)) & MASK32)) & MASK32


def _g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state: list[int], m: list[int]) -> None:
    # Columns
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    # Diagonals
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(
    chaining_value: list[int],
    block_words: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter & MASK32,
        (counter >> 32) & MASK32,
        block_len & MASK32,
        flags & MASK32,
    ]
    block = list(block_words)
    for idx in range(7):
        _round(state, block)
        if idx < 6:
            block = [block[i] for i in MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= chaining_value[i]
    return state


def _words_from_little_endian_bytes(data: bytes) -> list[int]:
    return list(struct.unpack("<16I", data))


class _Output:
    __slots__ = ("input_cv", "block_words", "counter", "block_len", "flags")

    def __init__(
        self,
        input_cv: list[int],
        block_words: list[int],
        counter: int,
        block_len: int,
        flags: int,
    ) -> None:
        self.input_cv = input_cv
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> list[int]:
        return _compress(
            self.input_cv, self.block_words, self.counter, self.block_len, self.flags
        )[:8]

    def root_output_bytes(self, length: int = OUT_LEN) -> bytes:
        out = bytearray()
        output_block_counter = 0
        while len(out) < length:
            words = _compress(
                self.input_cv,
                self.block_words,
                output_block_counter,
                self.block_len,
                self.flags | ROOT,
            )
            block_bytes = struct.pack("<16I", *words)
            take = min(len(block_bytes), length - len(out))
            out.extend(block_bytes[:take])
            output_block_counter += 1
        return bytes(out)


class _ChunkState:
    __slots__ = ("cv", "chunk_counter", "block", "block_len", "blocks_compressed", "flags")

    def __init__(self, key_words: list[int], chunk_counter: int, flags: int) -> None:
        self.cv = list(key_words)
        self.chunk_counter = chunk_counter
        self.block = bytearray(BLOCK_LEN)
        self.block_len = 0
        self.blocks_compressed = 0
        self.flags = flags

    def length(self) -> int:
        return BLOCK_LEN * self.blocks_compressed + self.block_len

    def start_flag(self) -> int:
        return CHUNK_START if self.blocks_compressed == 0 else 0

    def update(self, data: memoryview) -> None:
        pos = 0
        total = len(data)
        while pos < total:
            if self.block_len == BLOCK_LEN:
                block_words = _words_from_little_endian_bytes(bytes(self.block))
                self.cv = _compress(
                    self.cv,
                    block_words,
                    self.chunk_counter,
                    BLOCK_LEN,
                    self.flags | self.start_flag(),
                )[:8]
                self.blocks_compressed += 1
                self.block = bytearray(BLOCK_LEN)
                self.block_len = 0
            take = min(BLOCK_LEN - self.block_len, total - pos)
            self.block[self.block_len : self.block_len + take] = data[pos : pos + take]
            self.block_len += take
            pos += take

    def output(self) -> _Output:
        block_words = _words_from_little_endian_bytes(bytes(self.block))
        return _Output(
            list(self.cv),
            block_words,
            self.chunk_counter,
            self.block_len,
            self.flags | self.start_flag() | CHUNK_END,
        )


def _parent_output(
    left_cv: list[int], right_cv: list[int], key_words: list[int], flags: int
) -> _Output:
    return _Output(list(key_words), left_cv + right_cv, 0, BLOCK_LEN, PARENT | flags)


def _parent_cv(
    left_cv: list[int], right_cv: list[int], key_words: list[int], flags: int
) -> list[int]:
    return _parent_output(left_cv, right_cv, key_words, flags).chaining_value()


def blake3_digest(data: bytes | bytearray | memoryview, *, length: int = OUT_LEN) -> bytes:
    """Compute the BLAKE3 digest of ``data`` (default 32 bytes)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("blake3_digest expects bytes-like input")
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise ValueError("length must be a non-negative integer")
    key_words = list(IV)
    flags = 0
    chunk_state = _ChunkState(key_words, 0, flags)
    cv_stack: list[list[int]] = []

    view = memoryview(data)
    pos = 0
    total = len(view)
    while pos < total:
        if chunk_state.length() == CHUNK_LEN:
            chunk_cv = chunk_state.output().chaining_value()
            total_chunks = chunk_state.chunk_counter + 1
            while (total_chunks & 1) == 0:
                chunk_cv = _parent_cv(cv_stack.pop(), chunk_cv, key_words, flags)
                total_chunks >>= 1
            cv_stack.append(chunk_cv)
            chunk_state = _ChunkState(key_words, chunk_state.chunk_counter + 1, flags)
        take = min(CHUNK_LEN - chunk_state.length(), total - pos)
        chunk_state.update(view[pos : pos + take])
        pos += take

    output = chunk_state.output()
    while cv_stack:
        output = _parent_output(cv_stack.pop(), output.chaining_value(), key_words, flags)
    return output.root_output_bytes(length)


def blake3_hex(data: bytes | bytearray | memoryview, *, length: int = OUT_LEN) -> str:
    """Compute the lowercase hexadecimal BLAKE3 digest of ``data``."""
    return blake3_digest(data, length=length).hex()
