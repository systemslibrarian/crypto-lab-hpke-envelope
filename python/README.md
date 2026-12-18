# HPKE Envelope Challenge kit

Install the pinned dependency, then run the known RFC 9180 §9.1.1 construction:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python run_game.py solutions/auth_kci.py --trials 3
```

`forge(oracle)` must return exactly `(enc, ciphertext)`. Each fresh game exposes the compromised recipient private key, public sender and recipient keys, suite/context bytes, AAD, chosen plaintext and one attacker KEM input. The exact primitive plan is one `derive_public`, two `dh`, four `labeled_extract`, three `labeled_expand` and one `aead_seal` call. The checker independently performs RFC 9180 Auth recipient setup and open; it never exposes the claimed sender private key.
