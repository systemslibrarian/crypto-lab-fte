def forge(oracle) -> str:
    info = oracle.info()
    print("stego string:", info["stego"])
    print("its length n:", info["n"])
    print("pattern:", info["pattern"])

    # You may test up to 200 strings per game. The receiver accepts the original.
    print("receiver accepts it:", oracle.receiver_accepts(info["stego"]))

    # TODO: return a different string that the receiver accepts.
    # For now this returns the original, so the receiver reads the original message.
    return info["stego"]
