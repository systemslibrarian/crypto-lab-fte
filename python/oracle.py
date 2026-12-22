"""The substitution game: a hidden message travels as a harmless-looking string without a tag.

Every game sends a new message under new keys, and gives you the string. Your job is to return another
string that the receiver accepts and that opens to a different message. The authenticated mode, which
adds a tag to the same message, must refuse your string.

This file is a separate Python version of the game on the page. It uses only the Python standard
library and the files in labkit/.
"""

import hashlib
import re
import secrets
from collections import namedtuple

from labkit import authenticated, ff1
from labkit.aes import AES

Setup = namedtuple("Setup", "pattern n letters questions")
SETUP = {
    "phone-number": Setup(r"\(\d{3}\) \d{3}-\d{4}", 14, 3, 400),
    "base32-text": Setup("[a-z2-7]{1,64}", 32, 8, 200),
}
EXERCISES = tuple(SETUP)
INFO_LIMIT = 8
MAX_CHARACTERS = 64
MIN_STRINGS = 1_000_000  # The lab does not encrypt when fewer strings than this exist.
ROUNDS = 600_000  # PBKDF2 rounds, as on the page.

Fresh = namedtuple("Fresh", "passphrase salt message root")
Sent = namedtuple("Sent", "exercise form message stego keys salt root sealed")
Reading = namedtuple("Reading", "message refusal")
Checks = namedtuple("Checks", "accepted different_message authenticated_refuses reading")
Result = namedtuple("Result", "won title detail")


class PhoneNumbers:
    """Number the phone numbers: (000) 000-0000 is 0, and (999) 999-9999 is the last one."""

    @staticmethod
    def matches(text):
        return re.fullmatch(r"\([0-9]{3}\) [0-9]{3}-[0-9]{4}", text) is not None

    @staticmethod
    def count(n):
        return 10**10 if n == 14 else 0

    @staticmethod
    def number(text):
        return int("".join(character for character in text if character in "0123456789"))

    @staticmethod
    def text(number, n):
        digits = f"{number:010d}"
        return f"({digits[:3]}) {digits[3:6]}-{digits[6:]}"


class Base32Text:
    """Number the texts of one length in the order of their characters: 2 to 7, then a to z."""

    CHARACTERS = "234567abcdefghijklmnopqrstuvwxyz"

    @staticmethod
    def matches(text):
        return re.fullmatch("[a-z2-7]{1,64}", text) is not None

    @staticmethod
    def count(n):
        return 32**n

    @classmethod
    def number(cls, text):
        value = 0
        for character in text:
            value = 32 * value + cls.CHARACTERS.index(character)
        return value

    @classmethod
    def text(cls, number, n):
        return "".join(cls.CHARACTERS[number >> 5 * place & 31] for place in reversed(range(n)))


FORMS = {"phone-number": PhoneNumbers, "base32-text": Base32Text}


def fresh_input(exercise):
    """A new passphrase, salt, message and root key."""
    def letters(count):
        return "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(count))

    return Fresh(letters(24), secrets.token_bytes(16), letters(SETUP[exercise].letters), secrets.token_bytes(32))


def send_message(exercise, fresh):
    """Send one message in both modes."""
    form, n = FORMS[exercise], SETUP[exercise].n
    raw = hashlib.pbkdf2_hmac("sha256", fresh.passphrase.encode("utf-8"), fresh.salt, ROUNDS, 48)
    keys = AES(raw[:32]), AES(raw[32:])
    # The frame byte 0x01 stands in front of the encrypted message. Together they are one large number.
    number = int.from_bytes(b"\x01" + keys[0].ctr(fresh.message.encode("utf-8")), "big")
    stego = form.text(ff1.walk(ff1.encrypt, keys[1], fresh.salt, form.count(n), number), n)
    seal = authenticated.seal_fragments if exercise == "phone-number" else authenticated.seal
    sealed = seal(form, n, fresh.root, fresh.message)
    return Sent(exercise, form, fresh.message, stego, keys, fresh.salt, fresh.root, sealed)


def receive(text, sent):
    """Give one string to the unauthenticated receiver. It takes the length n from the string."""
    if not sent.form.matches(text):
        return Reading(None, "not-in-format")
    count = sent.form.count(len(text))
    if count < MIN_STRINGS:
        return Reading(None, "too-few-strings")
    message_key, ff1_key = sent.keys
    number = ff1.walk(ff1.decrypt, ff1_key, sent.salt, count, sent.form.number(text))
    framed = number.to_bytes((number.bit_length() + 7) // 8, "big")
    if framed[:1] != b"\x01":
        return Reading(None, "frame-byte")
    try:
        # utf-8-sig drops a byte order mark at the start, as the decoder of the browser does.
        return Reading(message_key.ctr(framed[1:]).decode("utf-8-sig"), None)
    except UnicodeDecodeError:
        return Reading(None, "utf-8")


def receive_authenticated(strings, sent):
    """Give strings to the receiver of the authenticated mode. None means that it refused them."""
    opened = authenticated.open_fragments if sent.exercise == "phone-number" else authenticated.open_one
    return opened(sent.form, strings, sent.root)


def evaluate(text, sent):
    """Decide each win condition on its own."""
    reading = receive(text, sent)
    places = range(len(sent.sealed))
    refused = [
        receive_authenticated([text if place == other else sent.sealed[other] for other in places], sent) is None
        for place in places
    ]
    return Checks(reading.message is not None, reading.message != sent.message, all(refused), reading)


def show_message(message):
    """Show a message in quotation marks. Unusual characters appear as their code point, like \\u{7}."""
    return '"' + "".join(c if " " <= c <= "~" else f"\\u{{{ord(c):x}}}" for c in message) + '"'


def judge(text, sent, asked):
    """Check one answer in both modes and name the first thing that went wrong."""
    checks = evaluate(text, sent)
    refused = "The receiver refused your string"
    refusal = checks.reading.refusal
    if refusal == "not-in-format":
        return Result(False, refused, "It does not match the pattern, so the receiver did not decrypt it.")
    if refusal == "too-few-strings":
        return Result(False, refused, f"It has {len(text)} {'character' if len(text) == 1 else 'characters'}. Only {sent.form.count(len(text)):,} strings of this length match the pattern, and this lab does not encrypt with fewer than {MIN_STRINGS:,}.")
    if refusal == "frame-byte":
        return Result(False, refused, "It matches the pattern, but the decrypted bytes do not start with the frame byte 0x01.")
    if refusal == "utf-8":
        return Result(False, refused, "It matches the pattern and the frame byte is right, but the decrypted message is not valid UTF-8 text.")
    read = show_message(checks.reading.message)
    if not checks.different_message:
        return Result(False, "The receiver read the original message", f"It read {read}, which is the message that was sent. Return a string that opens to a different message.")
    if not checks.authenticated_refuses:
        return Result(False, "Both modes accepted your string", "The attack must work only against the unauthenticated mode. The authenticated mode has to refuse the same string.")
    places = len(sent.sealed)
    end = "The authenticated mode refused your string." if places == 1 else (
        f"The authenticated mode sends {places} phone numbers, and it refused your string in place of each of them."
    )
    return Result(
        True,
        "The receiver accepted your substitute",
        f"The sender sent {show_message(sent.message)}, but the receiver read {read}. "
        f"Your program tested {asked} {'string' if asked == 1 else 'strings'}. {end}",
    )


def _read_text(value, wanted):
    """The same rules for a tested string and for the answer. A broken rule ends the game as an error."""
    if isinstance(value, bytes):
        raise TypeError(f'{wanted}, but this is a bytes value. Use .decode("ascii") to turn it into text.')
    if not isinstance(value, str):
        raise TypeError(f'{wanted}, for example the "stego" value from oracle.info().')
    # The page counts UTF-16 units. For every character in the two patterns, this is one unit.
    size = len(value.encode("utf-16-le", "surrogatepass")) // 2
    if not 1 <= size <= MAX_CHARACTERS:
        raise ValueError(f"{wanted} of 1 to {MAX_CHARACTERS} characters, but this one has {size}.")
    return value


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, sent=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._setup = SETUP[exercise]
        self._sent = sent or send_message(exercise, fresh_input(exercise))
        self._calls = 0
        self._asked = 0

    def info(self, *nothing):
        """The public facts: the stego string, the pattern of the format and the length n."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        if nothing not in ((), ([],), ((),)):  # The page cannot tell an empty list from no argument.
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"stego": self._sent.stego, "pattern": self._setup.pattern, "n": self._setup.n}

    def receiver_accepts(self, text):
        """True when the receiver without a tag opens this string, else False. Every call is counted."""
        self._asked += 1
        if self._asked > self._setup.questions:
            raise RuntimeError(f"over budget: this game allows {self._setup.questions} calls to receiver_accepts()")
        return receive(_read_text(text, "oracle.receiver_accepts(text) needs one text string"), self._sent).message is not None

    def finish(self, answer):
        return judge(_read_text(answer, "forge(oracle) must return one text string"), self._sent, self._asked)


def create_game(exercise):
    return Game(exercise)
