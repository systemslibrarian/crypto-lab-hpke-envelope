def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()

    # Build RFC 9180 AuthDecap from the compromised recipient key.
    # Return exactly (enc, ciphertext).
    raise NotImplementedError("construct the Auth-mode KCI forgery")
