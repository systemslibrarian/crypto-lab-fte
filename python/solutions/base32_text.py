import secrets

CHARACTERS = "234567abcdefghijklmnopqrstuvwxyz"
TESTS = 200


def valid_texts(size: int) -> int:
    """Count the byte strings of this size that are valid UTF-8 text."""
    counts = [1]
    for length in range(1, size + 1):
        # The last character takes 1, 2, 3 or 4 bytes. This many characters exist of each size:
        kinds = ((1, 128), (2, 1920), (3, 61440), (4, 1048576))
        counts.append(sum(many * counts[length - step] for step, many in kinds if step <= length))
    return counts[size]


def share_accepted(n: int) -> float:
    """The share of all strings of length n that the receiver opens."""
    strings = 32**n
    if strings < 1_000_000:
        return 0.0  # The lab does not encrypt with so few strings.
    good = size = 0
    # A string opens when its decrypted number is the byte 0x01 followed by valid text.
    while 2 * 256**size <= strings:
        good += valid_texts(size)
        size += 1
    return good / strings


def forge(oracle) -> str:
    # The receiver takes the length n from the string that arrives. So the attacker chooses n.
    # At the sender's length 32, 1 string in 15 million opens. At length 5, it is 1 in 13.
    best = max(range(1, 65), key=share_accepted)

    for _ in range(TESTS):
        text = "".join(secrets.choice(CHARACTERS) for _ in range(best))
        if oracle.receiver_accepts(text):
            return text
    return text
