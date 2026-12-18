from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import (  # noqa: E402
    INFO_BUDGET,
    PRIMITIVE_BUDGET,
    Oracle,
)


def _load_solution():
    path = ROOT / "solutions" / "auth_kci.py"
    spec = importlib.util.spec_from_file_location("hpke_solution", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HpkeAuthKciKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads((ROOT / "fixtures" / "auth-kci.json").read_text())
        cls.solution = _load_solution()

    def test_contract_constants(self) -> None:
        self.assertEqual((INFO_BUDGET, PRIMITIVE_BUDGET), (1, 11))

    def test_rfc_vector_is_reproduced_through_the_kci_path(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        answer = self.solution.forge(oracle)
        self.assertEqual(answer[0].hex(), self.fixture["enc_hex"])
        self.assertEqual(answer[1].hex(), self.fixture["ciphertext_hex"])
        result = oracle.judge(answer)
        self.assertTrue(result.won)
        self.assertTrue(result.auth_opened)
        self.assertTrue(result.exact_plaintext)

    def test_known_solution_forges_fresh_trials(self) -> None:
        for oracle in (Oracle(), Oracle(), Oracle()):
            result = oracle.judge(self.solution.forge(oracle))
            self.assertTrue(result.won)
            self.assertEqual(result.primitive_calls, 11)

    def test_info_discloses_skR_but_never_skS(self) -> None:
        info = Oracle.from_fixture(self.fixture).info()
        self.assertIn("recipient_private_key", info)
        self.assertIn("sender_public_key", info)
        self.assertNotIn("sender_private_key", info)
        self.assertFalse(info["sender_private_key_disclosed"])

    def test_schemas_budgets_and_random_forgery_fail_closed(self) -> None:
        wrong = Oracle.from_fixture(self.fixture)
        with self.assertRaisesRegex(TypeError, "exactly"):
            wrong.dh({"private_key": wrong.recipient_sk})

        over = Oracle.from_fixture(self.fixture)
        for _ in range(PRIMITIVE_BUDGET):
            over.derive_public(over.forge_ikm)
        with self.assertRaisesRegex(RuntimeError, "budget"):
            over.derive_public(over.forge_ikm)

        blind = Oracle.from_fixture(self.fixture)
        result = blind.judge((blind.sender_pk, bytes(len(blind.plaintext) + 16)))
        self.assertFalse(result.won)
        self.assertFalse(result.auth_opened)
        self.assertFalse(result.exact_primitive_plan)


if __name__ == "__main__":
    unittest.main()
