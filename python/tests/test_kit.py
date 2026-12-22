"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import functools
import json
import secrets
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import authenticated, ff1  # noqa: E402
from labkit.aes import AES  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "substitution.json").read_text(encoding="utf-8"))
FILES = {"phone-number": "phone_number.py", "base32-text": "base32_text.py"}


@functools.lru_cache(maxsize=None)
def fixture_sent(exercise):
    """The fixture message, sent once for all tests, because the key derivation is slow."""
    data = FIXTURE[exercise]
    fresh = oracle.Fresh(data["passphrase"], bytes.fromhex(data["salt"]), data["message"], bytes.fromhex(data["root"]))
    return oracle.send_message(exercise, fresh)


def accepted_by_both():
    """A genuine last fragment, with a salt under which the other receiver opens it too."""
    sent = fixture_sent("phone-number")
    for salt in range(256):
        changed = sent._replace(salt=bytes([salt]) * 16)
        if oracle.receive(sent.sealed[-1], changed).message is not None:
            return changed, sent.sealed[-1]
    raise AssertionError("no salt opens this string")


class CipherTests(unittest.TestCase):
    def test_published_aes_and_ff1_samples_are_reproduced(self):
        for row in FIXTURE["fips197"]:
            block = AES(bytes.fromhex(row["key"])).encrypt(bytes.fromhex(row["plaintext"]))
            self.assertEqual(block.hex(), row["ciphertext"])
        for row in FIXTURE["nist_ff1"]:
            radix, digits = row["radix"], len(row["plaintext"])
            first, second = int(row["plaintext"], radix), int(row["ciphertext"], radix)
            arguments = AES(bytes.fromhex(row["key"])), bytes.fromhex(row["tweak"]), radix, digits
            self.assertEqual(ff1.encrypt(*arguments, first), second)
            self.assertEqual(ff1.decrypt(*arguments, second), first)

    def test_both_modes_match_the_fixture(self):
        for exercise in oracle.EXERCISES:
            data, sent = FIXTURE[exercise], fixture_sent(exercise)
            self.assertEqual((sent.stego, sent.sealed), (data["stego"], data["sealed"]))
            self.assertEqual((oracle.SETUP[exercise].pattern, oracle.SETUP[exercise].n), (data["pattern"], data["n"]))
            self.assertEqual(oracle.receive(sent.stego, sent), (data["message"], None))
            self.assertEqual(oracle.receive_authenticated(sent.sealed, sent), data["message"])
            for case in data["cases"]:
                expected = (None, case["refusal"]) if case["refusal"] else (case["message"], None)
                self.assertEqual(oracle.receive(case["text"], sent), expected, case["text"])

    def test_every_string_has_one_number_and_the_counts_are_exact(self):
        for row in FIXTURE["accepted_strings"]:
            form, n, strings = oracle.FORMS[row["exercise"]], row["n"], int(row["strings"])
            self.assertEqual(form.count(n), strings)
            for number in (0, 1, strings // 3, strings - 1):
                text = form.text(number, n)
                self.assertTrue(form.matches(text) and len(text) == n and form.number(text) == number, text)
        solution = {"__name__": "solution"}
        exec((ROOT / "solutions" / "base32_text.py").read_text(encoding="utf-8"), solution)
        for row in FIXTURE["accepted_strings"][1:]:
            self.assertEqual(solution["share_accepted"](row["n"]), int(row["accepted"]) / int(row["strings"]))
        self.assertEqual(max(range(1, 65), key=solution["share_accepted"]), 5)

    def test_the_authenticated_mode_refuses_other_orders_counts_and_keys(self):
        sent = fixture_sent("phone-number")
        for strings in (sent.sealed[::-1], sent.sealed[:-1], sent.sealed + sent.sealed[:1]):
            self.assertIsNone(authenticated.open_fragments(sent.form, strings, sent.root))
        self.assertIsNone(authenticated.open_fragments(sent.form, sent.sealed, bytes(32)))
        text = fixture_sent("base32-text")
        self.assertIsNone(authenticated.open_one(text.form, text.sealed, bytes(32)))


class GameTests(unittest.TestCase):
    def title(self, text, sent):
        return oracle.judge(text, sent, 7).title

    def test_each_win_condition_matters_on_its_own(self):
        for exercise in oracle.EXERCISES:
            sent = fixture_sent(exercise)
            for case in FIXTURE[exercise]["cases"]:
                result = oracle.judge(case["text"], sent, 7)
                self.assertEqual(result.won, not case["refusal"], case["text"])
                title = "The receiver refused your string" if case["refusal"] else "The receiver accepted your substitute"
                self.assertEqual(result.title, title)
            self.assertEqual(self.title(sent.stego, sent), "The receiver read the original message")
        other = FIXTURE["base32-text"]["same_message_other_string"]
        self.assertEqual(self.title(other, fixture_sent("base32-text")), "The receiver read the original message")
        both, text = accepted_by_both()
        self.assertEqual(oracle.evaluate(text, both)[:3], (True, True, False))
        self.assertEqual(self.title(text, both), "Both modes accepted your string")

    def test_the_explanations_use_the_words_of_the_page(self):
        phone, base32 = fixture_sent("phone-number"), fixture_sent("base32-text")
        opened, _, no_frame, no_text = (case["text"] for case in FIXTURE["phone-number"]["cases"])
        self.assertEqual(
            oracle.judge(opened, phone, 7).detail,
            'The sender sent "fte", but the receiver read "=\\u{17}\\u{274}". Your program tested 7 strings. '
            "The authenticated mode sends 5 phone numbers, and it refused your string in place of each of them.",
        )
        self.assertIn("Your program tested 1 string. The authenticated mode refused your string.",
                      oracle.judge(FIXTURE["base32-text"]["cases"][0]["text"], base32, 1).detail)
        for text, sent, words in (
            ("(555) 123-456", phone, "does not match the pattern"),
            ("(555) 123-4567\n", phone, "does not match the pattern"),
            ("(५५५) 123-4567", phone, "does not match the pattern"),
            ("abc", base32, "It has 3 characters. Only 32,768 strings of this length match the pattern"),
            ("a", base32, "It has 1 character. Only 32 strings of this length match the pattern"),
            (no_frame, phone, "do not start with the frame byte 0x01"),
            (no_text, phone, "not valid UTF-8 text"),
            (phone.stego, phone, 'It read "fte", which is the message that was sent'),
        ):
            self.assertIn(words, oracle.judge(text, sent, 7).detail)
        self.assertEqual(oracle.show_message('a b~"\0\x7f\xe9\U0001f600'), '"a b~"\\u{0}\\u{7f}\\u{e9}\\u{1f600}"')

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        for exercise in oracle.EXERCISES:
            facts = oracle.Game(exercise, fixture_sent(exercise)).info()
            self.assertEqual(facts, {key: FIXTURE[exercise][key] for key in ("stego", "pattern", "n")})
            first, second = oracle.fresh_input(exercise), oracle.fresh_input(exercise)
            self.assertEqual(len(first.message), oracle.SETUP[exercise].letters)
            self.assertTrue(first.passphrase != second.passphrase and first.salt != second.salt and first.root != second.root)
        self.assertGreater(len({oracle.fresh_input("phone-number").message for _ in range(3)}), 1)
        self.assertNotEqual(*(oracle.create_game("phone-number").info() for _ in range(2)))

    def test_wrong_values_and_extra_calls_stop_the_game(self):
        def game():
            return oracle.Game("phone-number", fixture_sent("phone-number"))

        for wrong, error in (
            (None, TypeError), (7, TypeError), (b"(555) 123-4567", TypeError), (("a", "b"), TypeError),
            ("", ValueError), ("a" * 65, ValueError), ("\U0001f600" * 33, ValueError),
        ):
            with self.assertRaisesRegex(error, r"forge\(oracle\) must return one text string"):
                game().finish(wrong)
            with self.assertRaisesRegex(error, r"receiver_accepts\(text\) needs one text string"):
                game().receiver_accepts(wrong)
        self.assertFalse(game().finish("\U0001f600" * 32).won)

        for wrong in ("text", None, 0, ("a",), {}):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                game().info(wrong)
        self.assertEqual(game().info([]), game().info())  # The page cannot tell these two calls apart.
        busy = game()
        for _ in range(8):
            busy.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            busy.info()
        for exercise, questions in (("phone-number", 400), ("base32-text", 200)):
            busy = oracle.Game(exercise, fixture_sent(exercise))
            for _ in range(questions):
                self.assertFalse(busy.receiver_accepts("?"))
            with self.assertRaisesRegex(RuntimeError, f"allows {questions} calls"):
                busy.receiver_accepts("?")


class ProgramTests(unittest.TestCase):
    def test_solutions_win_and_controls_do_not(self):
        changes = {
            "phone-number": ('f"({digits[:3]}) {digits[3:6]}-{digits[6:]}"', "digits"),
            "base32-text": ("max(range(1, 65), key=share_accepted)", 'oracle.info()["n"]'),
        }
        for exercise, name in FILES.items():
            path = ROOT / "solutions" / name
            self.assertTrue(run_game.play(run_game.load_program(path)(), exercise).won, exercise)

            source = path.read_text(encoding="utf-8")
            before, after = changes[exercise]
            self.assertEqual(source.count(before), 1)
            namespace = {"__name__": "control"}
            exec(source.replace(before, after), namespace)
            game = oracle.Game(exercise, fixture_sent(exercise))
            player, _ = run_game.open_oracle(game)
            self.assertFalse(game.finish(namespace["forge"](player)).won, exercise)

    def test_a_blind_guess_wins_as_often_as_the_count_says(self):
        # 385,939,457 of the 10 billion phone numbers open: 3.86%. So 500 guesses win about 19 times.
        # 41 wins are five standard deviations above that, and 0 wins happen in 3 of a billion runs.
        sent, wins = fixture_sent("phone-number"), 0
        for _ in range(500):
            wins += oracle.receive(sent.form.text(secrets.randbelow(10**10), 14), sent).message is not None
        self.assertLessEqual(wins, 41)
        self.assertGreater(wins, 0)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "base32_text.py", "base32-text: 1/1 wins"),
            ("starters", "phone_number.py", "phone-number: 0/1 wins"),
            ("starters", "base32_text.py", "base32-text: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
