# FTE Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-fte/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/phone_number.py` and read it. It shows you what your program receives.
2. Run it. It returns the original string, so it wins no games yet.

   ```sh
   python3 run_game.py starters/phone_number.py
   ```

3. Change the program until it wins. Then do the same with `starters/base32_text.py`.

On Windows, type `py` instead of `python3`.

## The two exercises

A sender encrypts a short message and hides it in a string that matches a pattern: the stego string.
It carries no tag (a check value that only someone with the key can compute), so the receiver cannot
check who made it. You replace the string before it reaches the receiver.

| File | Pattern | Length of the string you receive | Strings you may test |
| --- | --- | --- | --- |
| `phone_number.py` | `\(\d{3}\) \d{3}-\d{4}` | 14 | 400 per game |
| `base32_text.py` | `[a-z2-7]{1,64}` | 32 | 200 per game |

- `oracle.info()` returns a dictionary with `stego` (the stego string that the sender sent), `pattern`
  and `n` (the length of that string). You may call it up to 8 times per game.
- `oracle.receiver_accepts(text)` returns `True` when the receiver opens the text without an error,
  and `False` when it refuses it. It does not say why.

Your program returns one string of 1 to 64 characters. You win when all three of these are true:

1. the receiver opens your string without an error;
2. the message it reads is not the message that was sent;
3. the authenticated mode, which protects the same message with a 64-bit tag, refuses your string.

Every game has a new message and new keys. `run_game.py` prints what happened in each game, then your
success rate with a 95% interval. Add `--trials 20` to play more games. It shows unusual characters of
a message as their code point, for example `\u{7}`.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the sender, the receiver and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: AES, the cipher FF1, the authenticated mode and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The encryption code here is slow and was written for teaching. Never use it to protect real data.
