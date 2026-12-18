def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    enc = oracle.derive_public(info["forge_ikm"])

    dh1 = oracle.dh({
        "private_key": info["recipient_private_key"],
        "public_key": enc,
    })
    dh2 = oracle.dh({
        "private_key": info["recipient_private_key"],
        "public_key": info["sender_public_key"],
    })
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
    ciphertext = oracle.aead_seal({
        "key": key,
        "nonce": nonce,
        "aad": info["aad"],
        "plaintext": info["plaintext"],
    })
    return enc, ciphertext
