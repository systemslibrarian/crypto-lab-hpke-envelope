def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()  # call it once
    for name, value in info.items():
        print(name, "=", value.hex() if isinstance(value, bytes) else value)

    # Every other method does one HPKE step and returns bytes.
    # derive_public takes bytes. The others take one dict:
    #
    # oracle.dh({"private_key": ..., "public_key": ...})
    #
    # oracle.labeled_extract({"suite_id": ..., "salt": ..., "label": ..., "ikm": ...})
    #   label "eae_prk" needs suite_id info["kem_suite_id"]
    #   labels "psk_id_hash", "info_hash", "secret" need info["hpke_suite_id"]
    #
    # oracle.labeled_expand({"suite_id": ..., "prk": ..., "label": ...,
    #                        "info": ..., "length": ...})
    #   label "shared_secret": info["kem_suite_id"], length 32
    #   label "key":           info["hpke_suite_id"], length 16
    #   label "base_nonce":    info["hpke_suite_id"], length 12
    #
    # oracle.aead_seal({"key": ..., "nonce": ..., "aad": ..., "plaintext": ...})
    #
    # Exhibit 1 on the page shows the formula of every step: choose mode Auth and
    # open "Show the real intermediates". The first input of LabeledExtract is the
    # salt, the first input of LabeledExpand is the prk, and "" is b"" here.
    enc = oracle.derive_public(info["forge_ikm"])  # your one-time public key

    # TODO: compute the key and the nonce that the recipient will use for this
    # enc, then seal info["plaintext"] with them.
    ciphertext = bytes(len(info["plaintext"]) + info["tag_bytes"])  # all zeros: refused
    return enc, ciphertext
