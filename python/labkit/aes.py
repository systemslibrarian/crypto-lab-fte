"""AES encryption of 16-byte blocks, in plain Python.

For this classroom game only. It is slow, and its running time depends on the key, so never use it
to protect real data. tests/test_kit.py compares it with the examples in FIPS 197, Appendix C.
"""

import struct


def _double(value):
    """Multiply by 2 in the number system that AES uses for bytes."""
    value <<= 1
    return value ^ 0x11B if value > 0xFF else value


def _make_tables():
    """Build the AES tables from their definition instead of listing 256 numbers."""
    powers = [1]  # The powers of 3 reach every byte value except 0.
    while len(powers) < 255:
        powers.append(powers[-1] ^ _double(powers[-1]))
    logs = {value: index for index, value in enumerate(powers)}

    box = []
    for value in range(256):
        inverse = powers[-logs[value]] if value else 0
        result = 0x63
        for turn in range(5):
            result ^= (inverse << turn | inverse >> 8 - turn) & 0xFF
        box.append(result)

    # One table for each row of the block: replace a byte and spread it over its column.
    words = [struct.unpack(">I", bytes((_double(b), b, b, _double(b) ^ b)))[0] for b in box]
    return box, [[(word >> 8 * row | word << 32 - 8 * row) & 0xFFFFFFFF for word in words] for row in range(4)]


_BOX, (_T0, _T1, _T2, _T3) = _make_tables()


def _replace(word):
    return _BOX[word >> 24] << 24 | _BOX[word >> 16 & 255] << 16 | _BOX[word >> 8 & 255] << 8 | _BOX[word & 255]


class AES:
    """One key of 16, 24 or 32 bytes, ready to encrypt."""

    def __init__(self, key):
        size = len(key) // 4
        if len(key) not in (16, 24, 32):
            raise ValueError("an AES key has 16, 24 or 32 bytes")
        words = list(struct.unpack(f">{size}I", key))
        constant = 1
        while len(words) < 4 * (size + 7):
            word = words[-1]
            if len(words) % size == 0:
                word = _replace((word << 8 | word >> 24) & 0xFFFFFFFF) ^ constant << 24
                constant = _double(constant)
            elif size == 8 and len(words) % 8 == 4:
                word = _replace(word)
            words.append(words[-size] ^ word)
        self._keys = [words[i:i + 4] for i in range(0, len(words), 4)]

    def encrypt(self, block):
        """Encrypt one block of 16 bytes."""
        first, *middle, last = self._keys
        a, b, c, d = (word ^ key for word, key in zip(struct.unpack(">4I", block), first))
        for k0, k1, k2, k3 in middle:
            a, b, c, d = (
                _T0[a >> 24] ^ _T1[b >> 16 & 255] ^ _T2[c >> 8 & 255] ^ _T3[d & 255] ^ k0,
                _T0[b >> 24] ^ _T1[c >> 16 & 255] ^ _T2[d >> 8 & 255] ^ _T3[a & 255] ^ k1,
                _T0[c >> 24] ^ _T1[d >> 16 & 255] ^ _T2[a >> 8 & 255] ^ _T3[b & 255] ^ k2,
                _T0[d >> 24] ^ _T1[a >> 16 & 255] ^ _T2[b >> 8 & 255] ^ _T3[c & 255] ^ k3,
            )
        rows = ((a, b, c, d), (b, c, d, a), (c, d, a, b), (d, a, b, c))
        return struct.pack(">4I", *(
            (_BOX[w >> 24] << 24 | _BOX[x >> 16 & 255] << 16 | _BOX[y >> 8 & 255] << 8 | _BOX[z & 255]) ^ key
            for (w, x, y, z), key in zip(rows, last)
        ))

    def cbc_mac(self, data):
        """Chain whole blocks, starting from zeros, and return the last encrypted block."""
        state = 0
        for i in range(0, len(data), 16):
            state = int.from_bytes(self.encrypt((state ^ int.from_bytes(data[i:i + 16], "big")).to_bytes(16, "big")), "big")
        return state.to_bytes(16, "big")

    def ctr(self, data):
        """Encrypt or decrypt in counter mode. The counter starts at zero, as on the page."""
        stream = b"".join(self.encrypt(i.to_bytes(16, "big")) for i in range((len(data) + 15) // 16))
        return bytes(x ^ y for x, y in zip(data, stream))
