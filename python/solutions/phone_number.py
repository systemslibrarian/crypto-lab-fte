import secrets

TESTS = 400


def forge(oracle) -> str:
    # Without the key you cannot choose the message. You do not need to: any message other than
    # the original wins. So try random strings of the format and let the receiver decide.
    for _ in range(TESTS):
        digits = f"{secrets.randbelow(10**10):010d}"
        text = f"({digits[:3]}) {digits[3:6]}-{digits[6:]}"
        if oracle.receiver_accepts(text):
            return text

    # About 1 phone number in 26 opens, so 400 refusals in a row almost never happen.
    return text
