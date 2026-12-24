"""The key-compromise impersonation game of the HPKE Envelope Challenge, for your own computer.

The recipient's private key skR has leaked; the sender's private key skS has not.
Your program gets skR, both public keys and one HPKE step per call, and must make
an RFC 9180 Auth-mode pair (enc, ciphertext) that the recipient accepts as a
message from the sender.

On the page the same game runs in src/challenge/auth-kci-forgery.ts with the
lab's own HPKE code. This file computes every step with Python's hashlib and hmac
and the `cryptography` package instead. The rules, limits, order of checks and
words are the page's: fixtures/decisions.json holds both to them.

This file is for this classroom game only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from hmac import new as hmac_new
from secrets import token_bytes
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MODE_AUTH = 0x02
NSK = 32
NPK = 32
NH = 32
NN = 12
NT = 16
NK = 16
INFO_BUDGET = 1
PRIMITIVE_BUDGET = 11
CALL_PLAN = {"derive_public": 1, "dh": 2, "labeled_extract": 4, "labeled_expand": 3, "aead_seal": 1}
KEM_SUITE_ID = b"KEM" + (0x0020).to_bytes(2, "big")
HPKE_SUITE_ID = (
    b"HPKE"
    + (0x0020).to_bytes(2, "big")
    + (0x0001).to_bytes(2, "big")
    + (0x0001).to_bytes(2, "big")
)
VERSION_LABEL = b"HPKE-v1"


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_new(salt, ikm, sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * NH:
        raise ValueError("invalid HKDF expand length")
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac_new(prk, previous + info + bytes([counter]), sha256).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def _labeled_extract(suite_id: bytes, salt: bytes, label: str, ikm: bytes) -> bytes:
    return _hkdf_extract(salt, VERSION_LABEL + suite_id + label.encode("ascii") + ikm)


def _labeled_expand(
    suite_id: bytes,
    prk: bytes,
    label: str,
    info: bytes,
    length: int,
) -> bytes:
    labeled_info = (
        length.to_bytes(2, "big")
        + VERSION_LABEL
        + suite_id
        + label.encode("ascii")
        + info
    )
    return _hkdf_expand(prk, labeled_info, length)


def _private(raw: bytes) -> X25519PrivateKey:
    if len(raw) != NSK:
        raise ValueError("X25519 private key must be exactly 32 bytes")
    return X25519PrivateKey.from_private_bytes(raw)


def _public(raw: bytes) -> X25519PublicKey:
    if len(raw) != NPK:
        raise ValueError("X25519 public key must be exactly 32 bytes")
    return X25519PublicKey.from_public_bytes(raw)


def _public_bytes(private_key: X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _derive_key_pair(ikm: bytes) -> tuple[bytes, bytes]:
    if len(ikm) != NSK:
        raise ValueError("derive_public IKM must be exactly 32 bytes")
    dkp_prk = _labeled_extract(KEM_SUITE_ID, b"", "dkp_prk", ikm)
    sk = _labeled_expand(KEM_SUITE_ID, dkp_prk, "sk", b"", NSK)
    return sk, _public_bytes(_private(sk))


def _dh(private_key: bytes, public_key: bytes) -> bytes:
    shared = _private(private_key).exchange(_public(public_key))
    if not any(shared):
        raise ValueError("X25519 produced the all-zero shared secret")
    return shared


class GameError(Exception):
    """A broken rule. The game ends as an error: never a win, never a loss."""


@dataclass
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict[str, Any] = field(default_factory=dict)


# ─── what a program may send (the page's checks, in the page's order) ────────

def _describe(value: Any) -> str:
    if value is None:
        return "None"
    if isinstance(value, bool):
        return "True or False"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, str):
        return "text"
    return "a dict"


def _bytes(value: Any, where: str, *, exact: int | None = None, maximum: int | None = None) -> bytes:
    """Bytes, or a list of whole numbers 0-255 (32.0 is the whole number 32, as on the page)."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        data = bytes(memoryview(value))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            if type(item) not in (int, float) or item != int(item) or not 0 <= item <= 255:
                raise GameError(f"{where} must be bytes, but item {index} of the list is not a whole number from 0 to 255.")
        data = bytes(int(item) for item in value)
    else:
        raise GameError(f"{where} must be bytes, but it is {_describe(value)}.")
    if exact is not None and len(data) != exact:
        raise GameError(f"{where} must be exactly {exact} bytes, but it has {len(data)}.")
    if maximum is not None and len(data) > maximum:
        raise GameError(f"{where} may have at most {maximum} bytes, but it has {len(data)}.")
    return data


def _record(value: Any, method: str, keys: tuple[str, ...]) -> dict[str, Any]:
    rule = f"oracle.{method} needs one dict with exactly these keys: {', '.join(keys)}."
    if not isinstance(value, dict):
        raise GameError(rule)
    missing = [key for key in keys if key not in value]
    extra = [str(key) for key in value if key not in keys]
    if missing:
        rule += f" Missing: {', '.join(missing)}."
    if extra:
        rule += f" Unexpected: {', '.join(extra)}."
    if missing or extra:
        raise GameError(rule)
    return value


def _same_suite(suite_id: bytes, expected: bytes, method: str, label: str) -> None:
    if suite_id != expected:
        name = "kem_suite_id" if expected == KEM_SUITE_ID else "hpke_suite_id"
        raise GameError(f'oracle.{method}: the label {label} needs the suite_id info["{name}"].')


# ─── the recipient: SetupAuthR and Open (RFC 9180, sections 4.1, 5.1 and 5.2) ─

def recipient_open(
    enc: bytes, ciphertext: bytes, recipient_sk: bytes, sender_pk: bytes, info: bytes, aad: bytes,
) -> bytes | None:
    """The plaintext, or None when the recipient refuses."""
    try:
        dh = _dh(recipient_sk, enc) + _dh(recipient_sk, sender_pk)
        kem_context = enc + _public_bytes(_private(recipient_sk)) + sender_pk
        eae_prk = _labeled_extract(KEM_SUITE_ID, b"", "eae_prk", dh)
        shared_secret = _labeled_expand(KEM_SUITE_ID, eae_prk, "shared_secret", kem_context, NH)
        psk_id_hash = _labeled_extract(HPKE_SUITE_ID, b"", "psk_id_hash", b"")
        info_hash = _labeled_extract(HPKE_SUITE_ID, b"", "info_hash", info)
        context = bytes([MODE_AUTH]) + psk_id_hash + info_hash
        secret = _labeled_extract(HPKE_SUITE_ID, shared_secret, "secret", b"")
        key = _labeled_expand(HPKE_SUITE_ID, secret, "key", context, NK)
        nonce = _labeled_expand(HPKE_SUITE_ID, secret, "base_nonce", context, NN)
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError):
        return None


class Game:
    """One fresh game. Every secret is drawn with the `secrets` module."""

    def __init__(self, fixture: dict[str, Any] | None = None) -> None:
        if fixture is None:
            self._recipient_sk, self._recipient_pk = _derive_key_pair(token_bytes(NSK))
            _, self._sender_pk = _derive_key_pair(token_bytes(NSK))
            suffix = token_bytes(8).hex()
            self._info = f"hpke-envelope/challenge/v1/{suffix}".encode()
            self._aad = f"claimed-sender=Sara;recipient=Ravi;context={suffix}".encode()
            self._plaintext = f"approved transfer {suffix}".encode()
            self._forge_ikm = token_bytes(NSK)
        else:
            self._recipient_sk = bytes.fromhex(fixture["recipient_private_key_hex"])
            self._recipient_pk = bytes.fromhex(fixture["recipient_public_key_hex"])
            self._sender_pk = bytes.fromhex(fixture["sender_public_key_hex"])
            self._info = bytes.fromhex(fixture["info_hex"])
            self._aad = bytes.fromhex(fixture["aad_hex"])
            self._plaintext = bytes.fromhex(fixture["plaintext_hex"])
            self._forge_ikm = bytes.fromhex(fixture["forge_ikm_hex"])
            if _public_bytes(_private(self._recipient_sk)) != self._recipient_pk:
                raise ValueError("fixture recipient key pair does not match")
        self._info_calls = 0
        self._counted = 0
        self._outputs: dict[str, list[bytes]] = {method: [] for method in CALL_PLAN}
        self._closed = False
        self._failed = False

    def _check_open(self) -> None:
        if self._closed or self._failed:
            raise GameError("This game has ended. Start a fresh game.")

    def _call(self, method: str, step: Any, argument: Any) -> bytes:
        """One counted call: charge the budget first, then check the argument, as on the page."""
        self._check_open()
        try:
            self._counted += 1
            if self._counted > PRIMITIVE_BUDGET:
                raise GameError(
                    f"Over budget: this game allows {PRIMITIVE_BUDGET} oracle calls, and your program made call number "
                    f"{self._counted} (oracle.{method}). The game ends as an error, never a win."
                )
            output = step(argument)
        except Exception:
            self._failed = True
            raise
        self._outputs[method].append(output)
        return output

    def info(self, argument: Any = None) -> dict[str, Any]:
        """The leaked key and every public value. Once per game; it is not a counted call."""
        self._check_open()
        try:
            self._info_calls += 1
            if self._info_calls > INFO_BUDGET:
                raise GameError(f"This game allows at most {INFO_BUDGET} calls to its public helper oracles.")
            if not (argument is None or (isinstance(argument, (list, tuple)) and len(argument) == 0)):
                raise GameError("Call oracle.info() with no argument.")
        except Exception:
            self._failed = True
            raise
        return {
            "recipient_private_key": self._recipient_sk,
            "recipient_public_key": self._recipient_pk,
            "sender_public_key": self._sender_pk,
            "kem_suite_id": KEM_SUITE_ID,
            "hpke_suite_id": HPKE_SUITE_ID,
            "mode": MODE_AUTH,
            "aead": "AES-128-GCM",
            "info": self._info,
            "aad": self._aad,
            "plaintext": self._plaintext,
            "forge_ikm": self._forge_ikm,
            "enc_bytes": NPK,
            "tag_bytes": NT,
            "primitive_budget": PRIMITIVE_BUDGET,
            "sender_private_key_disclosed": False,
            "call_plan": "; ".join(f"{method} ×{count}" for method, count in CALL_PLAN.items()),
        }

    def derive_public(self, argument: Any = None) -> bytes:
        def step(argument: Any) -> bytes:
            return _derive_key_pair(_bytes(argument, "oracle.derive_public: ikm", exact=NSK))[1]

        return self._call("derive_public", step, argument)

    def dh(self, argument: Any = None) -> bytes:
        def step(argument: Any) -> bytes:
            record = _record(argument, "dh", ("private_key", "public_key"))
            private_key = _bytes(record["private_key"], "oracle.dh: private_key", exact=NSK)
            public_key = _bytes(record["public_key"], "oracle.dh: public_key", exact=NPK)
            try:
                return _dh(private_key, public_key)
            except ValueError:
                raise GameError(
                    "oracle.dh: this public_key gives an all-zero shared secret, which RFC 9180 says to refuse."
                ) from None

        return self._call("dh", step, argument)

    def labeled_extract(self, argument: Any = None) -> bytes:
        def step(argument: Any) -> bytes:
            record = _record(argument, "labeled_extract", ("suite_id", "salt", "label", "ikm"))
            suite_id = _bytes(record["suite_id"], "oracle.labeled_extract: suite_id", maximum=16)
            salt = _bytes(record["salt"], "oracle.labeled_extract: salt", maximum=NH)
            ikm = _bytes(record["ikm"], "oracle.labeled_extract: ikm", maximum=512)
            label = record["label"]
            if label == "eae_prk":
                _same_suite(suite_id, KEM_SUITE_ID, "labeled_extract", label)
            elif label in ("psk_id_hash", "info_hash", "secret"):
                _same_suite(suite_id, HPKE_SUITE_ID, "labeled_extract", label)
            else:
                raise GameError('oracle.labeled_extract: label must be "eae_prk", "psk_id_hash", "info_hash" or "secret".')
            return _labeled_extract(suite_id, salt, label, ikm)

        return self._call("labeled_extract", step, argument)

    def labeled_expand(self, argument: Any = None) -> bytes:
        def step(argument: Any) -> bytes:
            record = _record(argument, "labeled_expand", ("suite_id", "prk", "label", "info", "length"))
            suite_id = _bytes(record["suite_id"], "oracle.labeled_expand: suite_id", maximum=16)
            prk = _bytes(record["prk"], "oracle.labeled_expand: prk", exact=NH)
            expand_info = _bytes(record["info"], "oracle.labeled_expand: info", maximum=512)
            label, length = record["label"], record["length"]
            if label == "shared_secret":
                suite, size = KEM_SUITE_ID, NH
            elif label == "key":
                suite, size = HPKE_SUITE_ID, NK
            elif label == "base_nonce":
                suite, size = HPKE_SUITE_ID, NN
            else:
                raise GameError('oracle.labeled_expand: label must be "shared_secret", "key" or "base_nonce".')
            _same_suite(suite_id, suite, "labeled_expand", label)
            if length != size:
                raise GameError(f"oracle.labeled_expand: the label {label} needs length {size}.")
            return _labeled_expand(suite_id, prk, label, expand_info, size)

        return self._call("labeled_expand", step, argument)

    def aead_seal(self, argument: Any = None) -> bytes:
        def step(argument: Any) -> bytes:
            record = _record(argument, "aead_seal", ("key", "nonce", "aad", "plaintext"))
            key = _bytes(record["key"], "oracle.aead_seal: key", exact=NK)
            nonce = _bytes(record["nonce"], "oracle.aead_seal: nonce", exact=NN)
            aad = _bytes(record["aad"], "oracle.aead_seal: aad", maximum=512)
            plaintext = _bytes(record["plaintext"], "oracle.aead_seal: plaintext", maximum=4096)
            return AESGCM(key).encrypt(nonce, plaintext, aad)

        return self._call("aead_seal", step, argument)

    def finish(self, answer: Any) -> Outcome:
        """Judge the program's answer. A wrong type or length ends the game as an error."""
        self._check_open()
        rule = "forge(oracle) must return exactly the tuple (enc, ciphertext)."
        try:
            # The page's Python runner turns a returned tuple into {"message": ..., "tag": ...}.
            if isinstance(answer, dict) and set(answer) == {"message", "tag"}:
                answer = [answer["message"], answer["tag"]]
            if not isinstance(answer, (list, tuple)) or len(answer) != 2:
                raise GameError(rule)
            enc = _bytes(answer[0], "The returned enc", exact=NPK)
            ciphertext = _bytes(answer[1], "The returned ciphertext", exact=len(self._plaintext) + NT)
        except Exception:
            self._failed = True
            raise
        self._closed = True
        opened = recipient_open(enc, ciphertext, self._recipient_sk, self._sender_pk, self._info, self._aad)
        return judge(opened, self._plaintext, enc, ciphertext, self._outputs, self._info_calls)


def judge(
    opened: bytes | None, plaintext: bytes, enc: bytes, ciphertext: bytes,
    outputs: dict[str, list[bytes]], info_calls: int,
) -> Outcome:
    """The page's five conditions, in the page's order."""
    auth_opened = opened is not None
    exact_plaintext = opened == plaintext
    derived_enc = outputs["derive_public"][:1] == [enc]
    sealed_ciphertext = outputs["aead_seal"][:1] == [ciphertext]
    counted = sum(len(values) for values in outputs.values())
    exact_plan = info_calls == INFO_BUDGET and {method: len(values) for method, values in outputs.items()} == CALL_PLAN
    won = auth_opened and exact_plaintext and derived_enc and sealed_ciphertext and exact_plan
    if won:
        detail = (
            "The recipient opened your ciphertext in Auth mode as a message from the sender and got the chosen plaintext. "
            "Your program never had the sender’s private key skS."
        )
    elif not auth_opened:
        detail = (
            "The recipient refused (enc, ciphertext). In Auth mode it opens only a ciphertext sealed with the key and nonce "
            "that it computes itself from enc, skR, pkS and info, and with the same aad."
        )
    elif not exact_plaintext:
        detail = "The recipient opened your ciphertext, but the message inside is not the chosen plaintext."
    elif not derived_enc:
        detail = "The recipient accepted your forgery, but this game needs the enc that your derive_public call returned."
    elif not sealed_ciphertext:
        detail = "The recipient accepted your forgery, but this game needs the ciphertext that your aead_seal call returned."
    else:
        detail = (
            "The recipient accepted your forgery, but this game needs one info call and exactly the "
            f"{PRIMITIVE_BUDGET} planned calls."
        )
    return Outcome(
        won=won,
        title="Forgery accepted" if won else "Forgery not accepted",
        detail=detail,
        record={
            "auth_opened": auth_opened,
            "exact_plaintext": exact_plaintext,
            "returned_derived_enc": derived_enc,
            "returned_sealed_ciphertext": sealed_ciphertext,
            "exact_primitive_plan": exact_plan,
            "info_calls": info_calls,
            "counted_calls": counted,
            "primitive_budget": PRIMITIVE_BUDGET,
        },
    )
