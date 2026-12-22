"""The authenticated mode of the page: a tag protects the message, and a wrong string is refused.

For this classroom game only. A `form` is one of the formats in oracle.py.
"""

import hashlib
import hmac

from labkit import ff1
from labkit.aes import AES

LABEL = b"crypto-lab-fte/v1/"
FRAME = b"\x01"
TAG_BYTES = 8
WINDOW = 16  # How many counters the receiver tries.


def _expand(key, info, size):
    """HKDF-SHA256 (RFC 5869) with an empty salt."""
    secret = hmac.new(bytes(32), key, hashlib.sha256).digest()
    out = block = b""
    number = 1
    while len(out) < size:
        block = hmac.new(secret, block + LABEL + info + bytes([number]), hashlib.sha256).digest()
        out += block
        number += 1
    return out[:size]


def _keys_from(root):
    """Yield the keys for counter 0, 1, 2 and so on: AES, MAC, FF1 key and FF1 tweak."""
    chain = _expand(root, b"chain-init", 32)
    while True:
        keys = _expand(chain, b"message", 88)
        yield AES(keys[:32]), keys[32:64], AES(keys[64:80]), keys[80:]
        chain = _expand(chain, b"chain-next", 32)


def _tag(mac_key, counter, ciphertext):
    data = LABEL + b"tag" + counter.to_bytes(8, "big") + ciphertext
    return hmac.new(mac_key, data, hashlib.sha256).digest()[:TAG_BYTES]


def _room(count):
    """Whole bytes that one string can carry when `count` strings exist."""
    return (count.bit_length() - 1) // 8


def _hide(form, n, payload, ff1_key, tweak):
    count = form.count(n)
    return form.text(ff1.walk(ff1.encrypt, ff1_key, tweak, count, int.from_bytes(payload, "big")), n)


def _show(form, text, ff1_key, tweak):
    """The payload behind the frame byte, or None when its shape is wrong."""
    count = form.count(len(text))
    value = ff1.walk(ff1.decrypt, ff1_key, tweak, count, form.number(text))
    payload = value.to_bytes(_room(count) + 1, "big").lstrip(b"\0")
    return payload[1:] if len(payload) == _room(count) and payload[:1] == FRAME else None


def seal(form, n, root, message):
    """One string that carries the padded message and its tag, sent with counter 0."""
    aes, mac_key, ff1_key, tweak = next(_keys_from(root))
    size = _room(form.count(n)) - 1 - TAG_BYTES
    ciphertext = aes.ctr((message.encode("utf-8") + b"\x80").ljust(size, b"\0"))
    return [_hide(form, n, FRAME + ciphertext + _tag(mac_key, 0, ciphertext), ff1_key, tweak)]


def open_one(form, strings, root):
    """Return the message, or None. The tag is checked before anything is decrypted."""
    (text,) = strings
    if not form.matches(text) or _room(form.count(len(text))) < TAG_BYTES + 3:
        return None  # Too short for a frame byte, a tag and one byte of text.
    for counter, (aes, mac_key, ff1_key, tweak) in zip(range(WINDOW), _keys_from(root)):
        payload = _show(form, text, ff1_key, tweak)
        if payload is None:
            continue
        ciphertext, tag = payload[:-TAG_BYTES], payload[-TAG_BYTES:]
        if hmac.compare_digest(tag, _tag(mac_key, counter, ciphertext)):
            return aes.ctr(ciphertext).rstrip(b"\0")[:-1].decode("utf-8")
    return None


def seal_fragments(form, n, root, message):
    """Several strings with one tag over the whole message. String i uses counter i."""
    keys = _keys_from(root)
    aes, mac_key, ff1_key, tweak = next(keys)
    data = message.encode("utf-8")
    ciphertext = aes.ctr(len(data).to_bytes(2, "big") + data)
    rest = ciphertext + _tag(mac_key, 0, ciphertext)
    room = _room(form.count(n))
    total = 1 + -((room - 2 - len(rest)) // (room - 1))
    strings, head = [], FRAME + bytes([total])
    for _ in range(total):
        take = room - len(head)
        strings.append(_hide(form, n, (head + rest[:take]).ljust(room, b"\0"), ff1_key, tweak))
        rest, head = rest[take:], FRAME
        _, _, ff1_key, tweak = next(keys)
    return strings


def open_fragments(form, strings, root):
    """Return the message, or None. All strings must match the format and the one tag must be right."""
    if not all(form.matches(text) for text in strings):
        return None
    keys, source = [], _keys_from(root)
    for base in range(WINDOW):
        while len(keys) < base + len(strings):
            keys.append(next(source))
        aes, mac_key, _, _ = keys[base]
        parts = []
        for text, (_, _, ff1_key, tweak) in zip(strings, keys[base:]):
            part = _show(form, text, ff1_key, tweak)
            if part is None or (not parts and part[0] != len(strings)):
                break
            parts.append(part)
        if len(parts) != len(strings):
            continue
        blob = parts[0][1:] + b"".join(parts[1:])
        end = 2 + int.from_bytes(aes.ctr(blob[:2]), "big")
        ciphertext, tag = blob[:end], blob[end:end + TAG_BYTES]
        if len(tag) == TAG_BYTES and hmac.compare_digest(tag, _tag(mac_key, base, ciphertext)):
            return aes.ctr(ciphertext)[2:].decode("utf-8")
    return None
