# HPKE Envelope Challenge: the Python kit

The same game as the Challenge on the HPKE Envelope page, on your own computer.
You need Python 3.10 or newer and one package, `cryptography`.

## Start here

Run these commands in this folder:

```sh
python3 -m venv .venv
. .venv/bin/activate        # on Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python run_game.py starters/forge.py                  # the starter: it loses every game
python run_game.py solutions/auth_kci.py --trials 20  # the worked attack
python -m unittest discover -s tests                  # the kit's own tests
```

Write your program in a new file, for example `my_forgery.py`, and run
`python run_game.py my_forgery.py`.

## The game

HPKE's Auth mode (RFC 9180) lets the recipient check who sent a message. The
recipient's private key skR has leaked. The sender's private key skS has not.
Your program is the attacker: it makes a pair `(enc, ciphertext)` that the
recipient accepts as a message from the sender.

Write `def forge(oracle) -> tuple[bytes, bytes]:`. The oracle has six methods.

- `oracle.info()` returns a dict with the leaked key and all public values. Call it
  once.
- `oracle.derive_public(ikm)` turns 32 random bytes into a one-time key pair and
  returns its public key, `enc`. `info["forge_ikm"]` holds 32 random bytes for it.
- `oracle.dh({"private_key": ..., "public_key": ...})` is one X25519 step.
- `oracle.labeled_extract({"suite_id": ..., "salt": ..., "label": ..., "ikm": ...})`
  is LabeledExtract. Label `eae_prk` needs `info["kem_suite_id"]`; labels
  `psk_id_hash`, `info_hash` and `secret` need `info["hpke_suite_id"]`.
- `oracle.labeled_expand({"suite_id": ..., "prk": ..., "label": ..., "info": ..., "length": ...})`
  is LabeledExpand. Label `shared_secret` needs `info["kem_suite_id"]` and length
  32; label `key` needs `info["hpke_suite_id"]` and length 16; label `base_nonce`
  needs `info["hpke_suite_id"]` and length 12.
- `oracle.aead_seal({"key": ..., "nonce": ..., "aad": ..., "plaintext": ...})`
  encrypts with AES-128-GCM.

Exhibit 1 on the page shows the formula of every step: choose mode Auth and open
"Show the real intermediates".

## How a game is won

You win when all of these are true:

- the recipient opens your pair in Auth mode, with pkS as the sender, and gets
  exactly the chosen plaintext;
- `enc` is what your `derive_public` call returned, and `ciphertext` is what your
  `aead_seal` call returned;
- your program called `info` once and made exactly the 11 counted calls:
  `derive_public` once, `dh` twice, `labeled_extract` four times, `labeled_expand`
  three times and `aead_seal` once.

Every game has new keys, a new info, a new aad and a new plaintext, drawn with
Python's `secrets` module. A program that seals with a guessed key passes the
16-byte tag check with probability about 2^-128, so in practice never.

These end the game and the whole batch as an error, never as a win or a loss,
even when your program catches the error:

- a wrong argument: missing or extra dict keys, a wrong length, label or suite_id;
- a twelfth counted call, or a second call to `info`;
- an answer that is not `(enc, ciphertext)` with 32 bytes and plaintext length + 16 bytes;
- a game that takes longer than 4 seconds, or a program that raises an error.

Before you run, predict: in Auth mode the sender mixes in DH(skS, pkR). Who else
can compute this value?

## What is in the kit

- `starters/forge.py`: the page's starter. Start from it.
- `solutions/auth_kci.py`: the page's worked attack. Try the Challenge yourself
  before you open it.
- `run_game.py`: plays fresh games and counts the wins. As on the page, your program
  runs in a separate Python process and gets only the six methods. The exit code is
  0 only when every game was won.
- `oracle.py`: the game itself. It computes HPKE with Python's `hashlib` and `hmac`
  and the `cryptography` package, not with the page's code.
- `labkit/helpers.py`: the helpers that the page gives every program (`hex`, `xor`,
  `blocks`, `concat`, `equal`, `complement`, `fill`).
- `fixtures/auth-kci.json`: the Auth-mode test vector of RFC 9180, Appendix A.1.
  The worked attack makes exactly this vector's enc and first ciphertext.
- `fixtures/decisions.json`: calls and answers with the result or refusal that each
  must get. The page's tests and the kit's tests both read it.
- `tests/test_kit.py`: the kit's tests.
