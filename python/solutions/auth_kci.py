def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    enc = oracle.derive_public(info["forge_ikm"])  # your one-time public key

    # The recipient computes DH(skR, enc) and DH(skR, pkS). You have skR, so you can too.
    dh1 = oracle.dh({
        "private_key": info["recipient_private_key"],
        "public_key": enc,
    })
    dh2 = oracle.dh({
        "private_key": info["recipient_private_key"],
        "public_key": info["sender_public_key"],
    })

    # The KEM step: both DH values and all three public keys give the shared secret.
    kem_context = enc + info["recipient_public_key"] + info["sender_public_key"]
    eae_prk = oracle.labeled_extract({
        "suite_id": info["kem_suite_id"],
        "salt": b"",
        "label": "eae_prk",
        "ikm": dh1 + dh2,
    })
    shared_secret = oracle.labeled_expand({
        "suite_id": info["kem_suite_id"],
        "prk": eae_prk,
        "label": "shared_secret",
        "info": kem_context,
        "length": 32,
    })

    # The key schedule. Auth mode uses no pre-shared key, so those inputs are empty.
    psk_id_hash = oracle.labeled_extract({
        "suite_id": info["hpke_suite_id"],
        "salt": b"",
        "label": "psk_id_hash",
        "ikm": b"",
    })
    info_hash = oracle.labeled_extract({
        "suite_id": info["hpke_suite_id"],
        "salt": b"",
        "label": "info_hash",
        "ikm": info["info"],
    })
    key_schedule_context = bytes([info["mode"]]) + psk_id_hash + info_hash
    secret = oracle.labeled_extract({
        "suite_id": info["hpke_suite_id"],
        "salt": shared_secret,
        "label": "secret",
        "ikm": b"",
    })
    key = oracle.labeled_expand({
        "suite_id": info["hpke_suite_id"],
        "prk": secret,
        "label": "key",
        "info": key_schedule_context,
        "length": 16,
    })
    nonce = oracle.labeled_expand({
        "suite_id": info["hpke_suite_id"],
        "prk": secret,
        "label": "base_nonce",
        "info": key_schedule_context,
        "length": 12,
    })

    # Seal the chosen plaintext as the first message, whose nonce is base_nonce itself.
    ciphertext = oracle.aead_seal({
        "key": key,
        "nonce": nonce,
        "aad": info["aad"],
        "plaintext": info["plaintext"],
    })
    return enc, ciphertext
