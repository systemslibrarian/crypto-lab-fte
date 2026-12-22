"""FF1, the format-preserving cipher of NIST SP 800-38G, and cycle walking on top of it.

For this classroom game only. tests/test_kit.py compares it with the nine samples that NIST
published for FF1.
"""


def _rounds(aes, tweak, radix, digits, value, order):
    """Ten rounds on a number with a fixed count of digits. `order` is 0 to 9, or 9 to 0 to decrypt."""
    u = digits // 2
    v = digits - u
    size = ((radix**v - 1).bit_length() + 7) // 8  # Bytes that hold the larger half.
    length = 4 * ((size + 3) // 4) + 4  # Bytes that each round adds as a number.
    start = (
        bytes([1, 2, 1]) + radix.to_bytes(3, "big") + bytes([10, u % 256])
        + digits.to_bytes(4, "big") + len(tweak).to_bytes(4, "big")
        + tweak + bytes(-(len(tweak) + size + 1) % 16)
    )
    forward = order[0] == 0
    left, right = divmod(value, radix**v)
    for i in order:
        half = right if forward else left
        block = aes.cbc_mac(start + bytes([i]) + half.to_bytes(size, "big"))
        stream, more = block, 1
        while len(stream) < length:
            stream += aes.encrypt(bytes(x ^ y for x, y in zip(block, more.to_bytes(16, "big"))))
            more += 1
        number = int.from_bytes(stream[:length], "big")
        modulus = radix ** (v if i % 2 else u)
        if forward:
            left, right = right, (left + number) % modulus
        else:
            left, right = (right - number) % modulus, left
    return left * radix**v + right


def encrypt(aes, tweak, radix, digits, value):
    return _rounds(aes, tweak, radix, digits, value, range(10))


def decrypt(aes, tweak, radix, digits, value):
    return _rounds(aes, tweak, radix, digits, value, range(9, -1, -1))


def walk(cipher, aes, tweak, count, value):
    """Apply `cipher` to bits until the result is below `count`. This permutes the numbers 0 to count - 1."""
    bits = (count - 1).bit_length()
    while True:
        value = cipher(aes, tweak, 2, bits, value)
        if value < count:
            return value
