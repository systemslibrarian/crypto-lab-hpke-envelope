"""Native home-practice model of the HPKE Auth KCI Challenge."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from hmac import new as hmac_new
from secrets import token_bytes
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidTag

MODE_AUTH = 0x02
NSK = 32
NPK = 32
NH = 32
NN = 12
NT = 16
NK = 16
INFO_BUDGET = 1
PRIMITIVE_BUDGET = 11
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


def _record(value: Any, fields: tuple[str, ...], where: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != set(fields):
        raise TypeError(f"{where} requires exactly: {', '.join(fields)}")
    return value


def _bytes(value: Any, where: str, length: int | None = None, maximum: int = 512) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{where} must be bytes")
    if length is not None and len(value) != length:
        raise ValueError(f"{where} must be exactly {length} bytes")
    if len(value) > maximum:
        raise ValueError(f"{where} is too long")
    return value


@dataclass(frozen=True)
class Judgement:
    won: bool
    auth_opened: bool
    exact_plaintext: bool
    returned_derived_enc: bool
    returned_sealed_ciphertext: bool
    exact_primitive_plan: bool
    info_calls: int
    primitive_calls: int


class Oracle:
    def __init__(self) -> None:
        self.recipient_sk, self.recipient_pk = _derive_key_pair(token_bytes(NSK))
        self.sender_sk, self.sender_pk = _derive_key_pair(token_bytes(NSK))
        suffix = token_bytes(8).hex()
        self.info_bytes = f"hpke-envelope/challenge/v1/{suffix}".encode()
        self.aad = f"claimed-sender=Sara;recipient=Ravi;context={suffix}".encode()
        self.plaintext = f"approved transfer {suffix}".encode()
        self.forge_ikm = token_bytes(NSK)
        self._reset_counts()

    def _reset_counts(self) -> None:
        self.info_calls = 0
        self.primitive_calls = 0
        self.method_counts: dict[str, int] = {}
        self.outputs: dict[str, list[bytes]] = {}

    @classmethod
    def from_fixture(cls, fixture: dict[str, Any]) -> "Oracle":
        oracle = cls.__new__(cls)
        oracle.recipient_sk = bytes.fromhex(fixture["recipient_private_key_hex"])
        oracle.recipient_pk = bytes.fromhex(fixture["recipient_public_key_hex"])
        oracle.sender_sk = bytes.fromhex(fixture["sender_private_key_hex"])
        oracle.sender_pk = bytes.fromhex(fixture["sender_public_key_hex"])
        oracle.info_bytes = bytes.fromhex(fixture["info_hex"])
        oracle.aad = bytes.fromhex(fixture["aad_hex"])
        oracle.plaintext = bytes.fromhex(fixture["plaintext_hex"])
        oracle.forge_ikm = bytes.fromhex(fixture["forge_ikm_hex"])
        if _public_bytes(_private(oracle.recipient_sk)) != oracle.recipient_pk:
            raise ValueError("fixture recipient key pair does not match")
        if _public_bytes(_private(oracle.sender_sk)) != oracle.sender_pk:
            raise ValueError("fixture sender key pair does not match")
        oracle._reset_counts()
        return oracle

    def _charge(self, method: str) -> None:
        self.primitive_calls += 1
        self.method_counts[method] = self.method_counts.get(method, 0) + 1
        if self.primitive_calls > PRIMITIVE_BUDGET:
            raise RuntimeError(f"primitive budget exceeded: {PRIMITIVE_BUDGET} calls")

    def _save(self, method: str, value: bytes) -> bytes:
        self.outputs.setdefault(method, []).append(value)
        return value

    def info(self) -> dict[str, Any]:
        self.info_calls += 1
        if self.info_calls > INFO_BUDGET:
            raise RuntimeError("oracle.info() may be called exactly once")
        return {
            "recipient_private_key": self.recipient_sk,
            "recipient_public_key": self.recipient_pk,
            "sender_public_key": self.sender_pk,
            "kem_suite_id": KEM_SUITE_ID,
            "hpke_suite_id": HPKE_SUITE_ID,
            "mode": MODE_AUTH,
            "aead": "AES-128-GCM",
            "info": self.info_bytes,
            "aad": self.aad,
            "plaintext": self.plaintext,
            "forge_ikm": self.forge_ikm,
            "enc_bytes": NPK,
            "tag_bytes": NT,
            "primitive_budget": PRIMITIVE_BUDGET,
            "sender_private_key_disclosed": False,
            "call_plan": (
                "derive_public ×1; dh ×2; labeled_extract ×4; "
                "labeled_expand ×3; aead_seal ×1"
            ),
        }

    def derive_public(self, ikm: bytes) -> bytes:
        self._charge("derive_public")
        _, public_key = _derive_key_pair(_bytes(ikm, "derive_public IKM", NSK))
        return self._save("derive_public", public_key)

    def dh(self, value: dict[str, Any]) -> bytes:
        self._charge("dh")
        record = _record(value, ("private_key", "public_key"), "oracle.dh")
        shared = _dh(
            _bytes(record["private_key"], "dh private_key", NSK),
            _bytes(record["public_key"], "dh public_key", NPK),
        )
        return self._save("dh", shared)

    def labeled_extract(self, value: dict[str, Any]) -> bytes:
        self._charge("labeled_extract")
        record = _record(value, ("suite_id", "salt", "label", "ikm"), "oracle.labeled_extract")
        suite_id = _bytes(record["suite_id"], "extract suite_id", maximum=16)
        salt = _bytes(record["salt"], "extract salt", maximum=NH)
        ikm = _bytes(record["ikm"], "extract ikm", maximum=512)
        label = record["label"]
        if not isinstance(label, str):
            raise TypeError("extract label must be text")
        if label == "eae_prk":
            expected = KEM_SUITE_ID
        elif label in {"psk_id_hash", "info_hash", "secret"}:
            expected = HPKE_SUITE_ID
        else:
            raise ValueError("unsupported labeled_extract label")
        if suite_id != expected:
            raise ValueError("labeled_extract suite identifier does not match the label")
        return self._save(
            "labeled_extract", _labeled_extract(suite_id, salt, label, ikm),
        )

    def labeled_expand(self, value: dict[str, Any]) -> bytes:
        self._charge("labeled_expand")
        record = _record(
            value, ("suite_id", "prk", "label", "info", "length"),
            "oracle.labeled_expand",
        )
        suite_id = _bytes(record["suite_id"], "expand suite_id", maximum=16)
        prk = _bytes(record["prk"], "expand prk", NH)
        expand_info = _bytes(record["info"], "expand info", maximum=512)
        label = record["label"]
        length = record["length"]
        expected = {
            "shared_secret": (KEM_SUITE_ID, NH),
            "key": (HPKE_SUITE_ID, NK),
            "base_nonce": (HPKE_SUITE_ID, NN),
        }.get(label)
        if expected is None or not isinstance(length, int):
            raise ValueError("unsupported labeled_expand label or length")
        if suite_id != expected[0] or length != expected[1]:
            raise ValueError("labeled_expand suite identifier or length is wrong")
        return self._save(
            "labeled_expand",
            _labeled_expand(suite_id, prk, label, expand_info, length),
        )

    def aead_seal(self, value: dict[str, Any]) -> bytes:
        self._charge("aead_seal")
        record = _record(value, ("key", "nonce", "aad", "plaintext"), "oracle.aead_seal")
        key = _bytes(record["key"], "seal key", NK)
        nonce = _bytes(record["nonce"], "seal nonce", NN)
        aad = _bytes(record["aad"], "seal AAD", maximum=512)
        plaintext = _bytes(record["plaintext"], "seal plaintext", maximum=4096)
        return self._save("aead_seal", AESGCM(key).encrypt(nonce, plaintext, aad))

    def _exact_plan(self) -> bool:
        return self.info_calls == INFO_BUDGET and self.method_counts == {
            "derive_public": 1,
            "dh": 2,
            "labeled_extract": 4,
            "labeled_expand": 3,
            "aead_seal": 1,
        } and self.primitive_calls == PRIMITIVE_BUDGET

    def judge(self, answer: tuple[bytes, bytes]) -> Judgement:
        if not isinstance(answer, tuple) or len(answer) != 2:
            raise TypeError("forge(oracle) must return exactly (enc, ciphertext)")
        enc = _bytes(answer[0], "returned enc", NPK)
        ciphertext = _bytes(
            answer[1], "returned ciphertext", len(self.plaintext) + NT,
            maximum=4096 + NT,
        )
        auth_opened = False
        exact_plaintext = False
        try:
            dh_input = _dh(self.recipient_sk, enc) + _dh(self.recipient_sk, self.sender_pk)
            kem_context = enc + self.recipient_pk + self.sender_pk
            eae_prk = _labeled_extract(KEM_SUITE_ID, b"", "eae_prk", dh_input)
            shared_secret = _labeled_expand(
                KEM_SUITE_ID, eae_prk, "shared_secret", kem_context, NH,
            )
            psk_id_hash = _labeled_extract(HPKE_SUITE_ID, b"", "psk_id_hash", b"")
            info_hash = _labeled_extract(
                HPKE_SUITE_ID, b"", "info_hash", self.info_bytes,
            )
            schedule_context = bytes([MODE_AUTH]) + psk_id_hash + info_hash
            secret = _labeled_extract(
                HPKE_SUITE_ID, shared_secret, "secret", b"",
            )
            key = _labeled_expand(
                HPKE_SUITE_ID, secret, "key", schedule_context, NK,
            )
            nonce = _labeled_expand(
                HPKE_SUITE_ID, secret, "base_nonce", schedule_context, NN,
            )
            opened = AESGCM(key).decrypt(nonce, ciphertext, self.aad)
            auth_opened = True
            exact_plaintext = opened == self.plaintext
        except (InvalidTag, ValueError):
            pass

        returned_derived = bool(self.outputs.get("derive_public")) and (
            self.outputs["derive_public"][0] == enc
        )
        returned_sealed = bool(self.outputs.get("aead_seal")) and (
            self.outputs["aead_seal"][0] == ciphertext
        )
        exact_plan = self._exact_plan()
        won = (
            auth_opened
            and exact_plaintext
            and returned_derived
            and returned_sealed
            and exact_plan
        )
        return Judgement(
            won=won,
            auth_opened=auth_opened,
            exact_plaintext=exact_plaintext,
            returned_derived_enc=returned_derived,
            returned_sealed_ciphertext=returned_sealed,
            exact_primitive_plan=exact_plan,
            info_calls=self.info_calls,
            primitive_calls=self.primitive_calls,
        )
