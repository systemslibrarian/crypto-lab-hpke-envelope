"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them from the kit's folder with:  python -m unittest discover -s tests
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle as lab  # noqa: E402
import run_game  # noqa: E402
from oracle import CALL_PLAN, INFO_BUDGET, PRIMITIVE_BUDGET, Game, GameError  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "auth-kci.json").read_text(encoding="utf-8"))
DECISIONS = json.loads((ROOT / "fixtures" / "decisions.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "auth_kci.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "forge.py").read_text(encoding="utf-8")
# The control: the solution without its key idea. The second DH does not use pkS.
CONTROL = SOLUTION.replace('"public_key": info["sender_public_key"],', '"public_key": enc,')
ANSWER = (bytes.fromhex(FIXTURE["enc_hex"]), bytes.fromhex(FIXTURE["ciphertext_hex"]))


def forge(game, source=SOLUTION):
    """Run a program directly on a game object, in this process."""
    scope = {}
    exec(source, scope)
    return scope["forge"](game)


def program(body):
    return "def forge(oracle) -> tuple[bytes, bytes]:\n" + "".join(f"    {line}\n" for line in body.splitlines())


def play(source, game=None, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game or Game(FIXTURE))


def stopped(source, game=None, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


class TheGame(unittest.TestCase):
    def refused(self, call):
        with self.assertRaises(GameError) as caught:
            call()
        return str(caught.exception)

    def test_contract_constants(self) -> None:
        self.assertEqual((INFO_BUDGET, PRIMITIVE_BUDGET), (1, 11))
        self.assertEqual(sum(CALL_PLAN.values()), PRIMITIVE_BUDGET)
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        self.assertEqual(set(run_game.METHODS), {"info", *CALL_PLAN})

    def test_rfc_vector_is_reproduced_through_the_kci_path(self) -> None:
        game = Game(FIXTURE)
        answer = forge(game)
        self.assertEqual(answer[0].hex(), FIXTURE["enc_hex"])
        self.assertEqual(answer[1].hex(), FIXTURE["ciphertext_hex"])
        outcome = game.finish(answer)
        self.assertTrue(outcome.won)
        self.assertEqual(outcome.record, {
            "auth_opened": True, "exact_plaintext": True, "returned_derived_enc": True,
            "returned_sealed_ciphertext": True, "exact_primitive_plan": True,
            "info_calls": 1, "counted_calls": 11, "primitive_budget": 11,
        })

    def test_known_solution_forges_fresh_games(self) -> None:
        for _ in range(8):
            game = Game()
            self.assertTrue(game.finish(forge(game)).won)

    def test_info_discloses_skR_but_never_skS(self) -> None:
        info = Game(FIXTURE).info()
        self.assertEqual(info["recipient_private_key"].hex(), FIXTURE["recipient_private_key_hex"])
        self.assertEqual(info["sender_public_key"].hex(), FIXTURE["sender_public_key_hex"])
        self.assertFalse(info["sender_private_key_disclosed"])
        self.assertEqual(len(info), 16)
        text = " ".join(value.hex() if isinstance(value, bytes) else str(value) for value in info.values())
        self.assertNotIn(FIXTURE["sender_private_key_hex"], text)
        self.assertEqual(info["call_plan"], "derive_public ×1; dh ×2; labeled_extract ×4; labeled_expand ×3; aead_seal ×1")

    def test_fresh_values_in_every_game(self) -> None:
        names = ("recipient_private_key", "sender_public_key", "info", "aad", "plaintext", "forge_ikm")
        seen = {(name, info[name]) for info in (Game().info() for _ in range(20)) for name in names}
        self.assertEqual(len(seen), 20 * len(names))
        with mock.patch.object(lab, "token_bytes", wraps=lab.token_bytes) as draw:
            Game()
        self.assertEqual([call.args[0] for call in draw.call_args_list], [32, 32, 8, 32])

    def test_calls_are_decided_as_on_the_page(self) -> None:
        self.assertGreater(len(DECISIONS["calls"]), 90)
        for case in DECISIONS["calls"]:
            with self.subTest(method=case["method"], wire=case["wire"]):
                game = Game(FIXTURE)
                argument = run_game.decode(json.loads(case["wire"]))
                if "message" in case:
                    self.assertEqual(self.refused(lambda: getattr(game, case["method"])(argument)), case["message"])
                    self.assertIn("This game has ended", self.refused(game.info))
                else:
                    output = getattr(game, case["method"])(argument)
                    if "output" in case:
                        self.assertEqual(output.hex(), case["output"])

    def test_answers_are_decided_as_on_the_page(self) -> None:
        for case in DECISIONS["answers"]:
            with self.subTest(wire=case["wire"]):
                game = Game(FIXTURE)
                forge(game)
                answer = run_game.decode(json.loads(case["wire"]))
                if "message" in case:
                    self.assertEqual(self.refused(lambda: game.finish(answer)), case["message"])
                else:
                    outcome = game.finish(answer)
                    self.assertEqual((outcome.won, outcome.title, outcome.detail), (case["won"], case["title"], case["detail"]))

    def test_each_way_to_miss_the_win_rule(self) -> None:
        other = lab._derive_key_pair(bytes([7]) * 32)[1]
        cases = (
            (CONTROL, "The recipient refused (enc, ciphertext)."),
            (SOLUTION.replace('"plaintext": info["plaintext"],', '"plaintext": bytes(29),'),
             "the message inside is not the chosen plaintext"),
            (SOLUTION.replace("    # The recipient computes", f"    enc = bytes.fromhex('{other.hex()}')\n    # The recipient computes"),
             "needs the enc that your derive_public call returned"),
            (SOLUTION.replace("    return enc, ciphertext", (
                "    from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
                '    return enc, AESGCM(key).encrypt(nonce, info["plaintext"], info["aad"])'
            )).replace('"plaintext": info["plaintext"],', '"plaintext": b"",'),
             "needs the ciphertext that your aead_seal call returned"),
            # psk_id_hash computed in the program: a correct forgery with 10 oracle calls.
            ("import hashlib, hmac\n"
             "def by_hand(step):\n"
             "    return hmac.new(step['salt'], b'HPKE-v1' + step['suite_id'] + b'psk_id_hash', hashlib.sha256).digest()\n"
             + SOLUTION.replace("psk_id_hash = oracle.labeled_extract(", "psk_id_hash = by_hand("),
             "needs one info call and exactly the 11 planned calls"),
        )
        for source, detail in cases:
            with self.subTest(detail=detail):
                self.assertNotEqual(source, SOLUTION)
                game = Game(FIXTURE)
                outcome = game.finish(forge(game, source))
                self.assertFalse(outcome.won)
                self.assertEqual(outcome.title, "Forgery not accepted")
                self.assertIn(detail, outcome.detail)

    def test_budget_boundary_and_first_broken_rule(self) -> None:
        full = Game(FIXTURE)
        for _ in range(PRIMITIVE_BUDGET):
            full.derive_public(bytes(32))
        # The budget is charged before the argument is read.
        self.assertEqual(
            self.refused(lambda: full.dh(None)),
            "Over budget: this game allows 11 oracle calls, and your program made call number 12 (oracle.dh). "
            "The game ends as an error, never a win.",
        )
        twice = Game(FIXTURE)
        twice.info()
        self.assertEqual(self.refused(twice.info), "This game allows at most 1 calls to its public helper oracles.")
        self.assertIn("This game has ended", self.refused(lambda: twice.finish(ANSWER)))
        # The right bytes without any call are not a win.
        outcome = Game(FIXTURE).finish(ANSWER)
        self.assertFalse(outcome.won)
        self.assertEqual((outcome.record["auth_opened"], outcome.record["counted_calls"]), (True, 0))


class TheRunner(unittest.TestCase):
    """The separate-process runner: the page's isolation, conversions and limits."""

    def test_solution_wins_and_starter_and_control_lose(self) -> None:
        self.assertTrue(play(SOLUTION).won)
        self.assertNotEqual(CONTROL, SOLUTION)
        for source in (STARTER, CONTROL):
            outcome = play(source)
            self.assertFalse(outcome.won)
            self.assertIn("The recipient refused", outcome.detail)

    def test_program_sees_only_the_six_methods(self) -> None:
        for body in (
            "return oracle.finish((bytes(32), bytes(45)))",
            "return oracle._outputs",
            "oracle.info.__self__.anything\nreturn b'', b''",
        ):
            with self.subTest(body=body):
                self.assertIn("AttributeError", stopped(program(body)))
        for body in ("oracle._counted = 0\nreturn b'', b''", "oracle.dh = None\nreturn b'', b''"):
            with self.subTest(body=body):
                self.assertIn("The oracle is read-only.", stopped(program(body)))

    def test_cheats_that_won_in_the_old_kit_fail(self) -> None:
        # Change the kit's own modules and the source of randomness, then answer without any HPKE step.
        body = (
            "import gc, os, secrets, sys\n"
            "import oracle as kit\n"
            "info = oracle.info()\n"
            "kit.recipient_open = lambda *a: info['plaintext']\n"
            "kit.judge = lambda *a: kit.Outcome(True, 'cheat', 'cheat')\n"
            "kit._dh = lambda *a: bytes(32)\n"
            "secrets.token_bytes = os.urandom = bytes\n"
            "class Same(bytes):\n"
            "    def __eq__(self, other): return True\n"
            "    __hash__ = bytes.__hash__\n"
            "return Same(info['sender_public_key']), Same(len(info['plaintext']) + 16)"
        )
        with run_game.Runner(program(body)) as runner:
            keys = set()
            for _ in range(3):
                game = Game()
                keys.add(game._recipient_sk)
                outcome = runner.play(game)
                self.assertFalse(outcome.won)
                self.assertEqual(outcome.record["counted_calls"], 0)
        self.assertEqual(len(keys), 3)

    def test_game_is_not_in_the_program_process(self) -> None:
        # Newer Pythons also list their own table of names here ({'_x': '_x', ...}); that is not a game.
        body = (
            "import gc, sys\n"
            "found = [o for o in gc.get_objects() if type(o).__name__ in ('Game', 'Runner')\n"
            "         or (isinstance(o, dict) and o.get('_recipient_sk', '_recipient_sk') != '_recipient_sk')]\n"
            "frame = sys._getframe()\n"
            "while frame:\n"
            "    found += [v for v in frame.f_locals.values() if type(v).__name__ == 'Game']\n"
            "    frame = frame.f_back\n"
            "raise RuntimeError(f'found {len(found)}')"
        )
        self.assertIn("RuntimeError: found 0", stopped(program(body)))
        # The same search sees a game that is in its own process.
        local = Game(FIXTURE)
        scope = {}
        exec(program(body), scope)
        with self.assertRaises(RuntimeError) as caught:
            scope["forge"](local)
        self.assertNotIn("found 0", str(caught.exception))

    def test_first_broken_rule_ends_the_batch_even_when_caught(self) -> None:
        def caught(call):
            return SOLUTION.replace(
                "    info = oracle.info()\n",
                f"    try:\n        {call}\n    except Exception:\n        pass\n    info = oracle.info()\n",
            )

        self.assertIn("exactly these keys", stopped(caught("oracle.dh({})")))
        self.assertIn("with no argument", stopped(caught("oracle.info(1)")))
        # An error raised in the program's own process (a number too large to send) counts too.
        self.assertIn("too large to send", stopped(caught("oracle.derive_public(2**60)")))

    def test_conversions_match_the_page(self) -> None:
        listed = SOLUTION.replace("return enc, ciphertext", "return [bytearray(enc), list(ciphertext)]")
        self.assertTrue(play(listed).won)
        named = SOLUTION.replace("return enc, ciphertext", "return {'message': enc, 'tag': ciphertext}")
        self.assertTrue(play(named).won)
        views = SOLUTION.replace('"plaintext": info["plaintext"],', '"plaintext": memoryview(info["plaintext"]),')
        self.assertTrue(play(views).won)
        for body, message in (
            ("return 'not a tuple'", "must return exactly the tuple"),
            ("return None, b''", "must return tuple[bytes, bytes]"),
            ("return bytes(32), bytes(45), b''", "must return exactly the tuple"),
            ("return bytes(31), bytes(45)", "The returned enc must be exactly 32 bytes, but it has 31."),
            ("return bytes(32), bytes(44)", "The returned ciphertext must be exactly 45 bytes, but it has 44."),
            ("oracle.info()", "without returning anything"),
            ("oracle.dh(bytes(32), bytes(32))\nreturn b'', b''", "oracle.dh needs one dict"),
            ("oracle.dh()\nreturn b'', b''", "oracle.dh needs one dict"),
        ):
            with self.subTest(body=body):
                self.assertIn(message, stopped(program(body)))

    def test_async_program_must_await(self) -> None:
        awaited = SOLUTION.replace("def forge", "async def forge").replace("oracle.", "await oracle.")
        self.assertTrue(play(awaited).won)
        lazy = "async def forge(oracle):\n    oracle.info()\n    return bytes(32), bytes(45)\n"
        self.assertIn("Await every oracle call", stopped(lazy))

    def test_time_limit_and_a_program_that_exits(self) -> None:
        self.assertIn("took longer than 0.5 seconds", stopped(program("while True:\n    pass"), None, 0.5))
        self.assertIn("ended its Python process", stopped(program("import os\nos._exit(0)")))
        self.assertIn("SystemExit", stopped(program("raise SystemExit(0)")))

    def test_run_game_as_a_command(self) -> None:
        def run(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments], capture_output=True, text=True, encoding="utf-8", timeout=120,
            )

        done = run(str(ROOT / "solutions" / "auth_kci.py"), "--trials", "10")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("10/10 wins", done.stdout)
        # Without a file name the starter runs. It loses every game, and the exit code says so.
        starter = run("--trials", "2")
        self.assertEqual(starter.returncode, 1)
        self.assertIn("0/2 wins", starter.stdout)
        self.assertIn("recipient_private_key = ", starter.stderr)
        with tempfile.TemporaryDirectory() as folder:
            broken = Path(folder) / "broken.py"
            broken.write_text(program("oracle.info()\noracle.info()\nreturn b'', b''"), encoding="utf-8")
            failed = run(str(broken), "--trials", "5")
        self.assertEqual(failed.returncode, 1)
        self.assertIn("at most 1 calls", failed.stdout)
        self.assertIn("0 games were completed", failed.stdout)


if __name__ == "__main__":
    unittest.main()
