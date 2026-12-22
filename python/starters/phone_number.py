def forge(oracle) -> str:
    info = oracle.info()
    print("stego string:", info["stego"])
    print("pattern:", info["pattern"])

    # You may test up to 400 strings per game. The receiver accepts the original.
    print("receiver accepts it:", oracle.receiver_accepts(info["stego"]))

    # TODO: return a different phone number that the receiver accepts.
    # For now this returns the original, so the receiver reads the original message.
    return info["stego"]
