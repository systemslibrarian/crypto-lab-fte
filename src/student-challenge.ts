import "crypto-lab-hidden-bit/experiments/style.css";
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace
} from "crypto-lab-hidden-bit/experiments";

import base32TextSolution from "../python/solutions/base32_text.py?raw";
import phoneNumberSolution from "../python/solutions/phone_number.py?raw";
import base32TextStarter from "../python/starters/base32_text.py?raw";
import phoneNumberStarter from "../python/starters/phone_number.py?raw";
import { INFO_LIMIT, MAX_CHARACTERS, SETUP, createSubstitutionGame } from "./challenge/substitution.ts";

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }';

const SUCCESS =
  "Success is the share of fresh games you won. A game counts as won only when the receiver opens your string without an error, the message it reads is not the message that was sent, and the authenticated mode refuses the same string. The result is about the unauthenticated mode of this lab. AES and FF1 are not broken: your program never learns a key.";

const API =
  'def forge(oracle) -> str. oracle.info() returns a dictionary with "stego" (the stego string that the sender sent), "pattern" and "n" (the length of that string). oracle.receiver_accepts(text) returns True when the receiver opens the text without an error, and False when it refuses it.';

const QUICK_REFERENCE =
  'In this lab, <code>forge(oracle)</code> returns one text string, for example <code>return "(555) 123-4567"</code>. <code>f"{7:03d}"</code> is the text <code>007</code>, and <code>"".join(letters)</code> joins a list of letters into one text.';

const READING = [
  {
    href: "https://doi.org/10.6028/NIST.SP.800-38G",
    label: "NIST SP 800-38G: the standard that defines FF1, the cipher between the message and the string"
  }
];

const budget = (questions: number): string =>
  `You may test up to ${questions} strings per game with oracle.receiver_accepts(). It answers only True or False. oracle.info() does not count as a test, and you may call it up to ${INFO_LIMIT} times. You return one answer per game.`;

export const phoneNumber: StudentExercise<string> = {
  id: "fte-phone-number",
  label: "Replace a phone number",
  description:
    "A message of 3 letters travels as a phone number. Replace it with another phone number that the receiver accepts.",
  inputHint:
    "Return one phone number as text, with the same brackets, space and hyphen as the original: (555) 123-4567.",
  apiHint: API,
  metric: { kind: "ciphertext-forgery", explanation: SUCCESS },
  card: {
    construction:
      "The unauthenticated mode encrypts the message, puts the frame byte 0x01 in front of it, and turns the result into a phone number. The receiver does the same steps backwards. It refuses a string that does not match the pattern, a wrong frame byte, and a message that is not valid UTF-8 text. The string carries no tag. A tag is a check value that only someone with the key can compute.",
    game: "You receive the phone number that the sender sent, but no key. Return a different phone number that the receiver opens without an error.",
    budget: budget(SETUP["phone-number"].questions),
    predict:
      "Before you run anything, estimate how many phone numbers your program has to test until the receiver accepts one. The button in section 7 helps you to find an answer.",
    notes: ["You cannot choose the new message. Any message other than the original one counts."],
    links: READING
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: phoneNumberStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: phoneNumberSolution,
    title: "Test random phone numbers until one opens",
    prediction: "Every fresh game is won: 100% success. On average, the program tests 26 phone numbers.",
    explanation:
      "The receiver opens a phone number when the decrypted bytes are the frame byte and then valid UTF-8 text. Exactly 385,939,457 of the 10 billion phone numbers pass both checks. That is 3.9%, or about 1 phone number in 26, and it does not depend on the key. Other sections of this page round it to one in thirty. So 400 random phone numbers are all refused in only about 1 game in 7 million. The program never learns a key, and it cannot choose the new message. The authenticated mode sends the message as 5 phone numbers. Together they carry one 64-bit tag. When your phone number takes the place of one of them, the data changes, the tag no longer fits, and the receiver refuses the message."
  },
  createGame: () => createSubstitutionGame("phone-number")
};

export const base32Text: StudentExercise<string> = {
  id: "fte-base32-text",
  label: "Replace a longer string",
  description: `A message of 8 letters now travels as a string of ${SETUP["base32-text"].n} characters. The pattern allows 1 to ${MAX_CHARACTERS} characters.`,
  inputHint: "Return one text string that uses only the letters a to z and the digits 2 to 7.",
  apiHint: API,
  metric: { kind: "ciphertext-forgery", explanation: SUCCESS },
  card: {
    construction:
      "This is the same unauthenticated mode, and the receiver makes the same checks. Only the pattern and the message are new. As everywhere on this page, the receiver takes the length n from the string that arrives.",
    game: "You receive the string that the sender sent, but no key. Return a different string that the receiver opens without an error.",
    budget: budget(SETUP["base32-text"].questions),
    predict:
      "Before you run anything, decide whether random strings of 32 characters open more often or less often than random phone numbers.",
    notes: ["The receiver refuses a length when fewer than 1,000,000 strings of that length match the pattern, because this lab does not encrypt with so few strings."],
    links: READING
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: base32TextStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: base32TextSolution,
    title: "Send a much shorter string",
    prediction: "Every fresh game is won: 100% success. On average, the program tests 13 strings.",
    explanation:
      "The receiver takes the length from the string, so the attacker chooses it. Longer messages are less often valid UTF-8 text, and the frame byte is a stronger check for some lengths than for others. The program counts the strings that open for every length. At 32 characters, 1 string in 15 million opens. At 5 characters, 2,668,545 of the 33,554,432 strings open, which is about 1 in 13. So 200 random strings of 5 characters are all refused in only about 1 game in 16 million. The authenticated mode refuses them all, because 5 characters have no room for a 64-bit tag. A longer random string would need the right tag, and a random guess is right only once in 2^64 tries."
  },
  createGame: () => createSubstitutionGame("base32-text")
};

export function mountFteChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add("student-workspace");
  return mountStudentWorkspace(panel, {
    exercises: [phoneNumber, base32Text],
    kind: "Forge",
    level: "Advanced",
    heading: "Challenge",
    kicker: "STUDENT-WRITTEN PYTHON",
    goal: "Replace the string that the sender sent, so that the receiver reads a different message and reports no error.",
    intro:
      "The button in section 7 replaces your phone number with 60 others, and the receiver usually accepts a few of them. Now you write this attack yourself in Python. Your program receives one stego string, but no key, and returns another string. The receiver of the unauthenticated mode must accept your string, and the authenticated mode of sections 8 and 9 must refuse it.",
    rules:
      "Every game sends a new message under new keys. You win a game when all three are true: the receiver opens your string without an error, the message it reads is not the message that was sent, and the authenticated mode refuses your string. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.",
    runtimeHint:
      "Every game starts your program again from the beginning, with a new message and new keys. Making the keys takes about a second for each game. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.",
    traceHint:
      "This shows the strings that your program tested, the answers it got, and the message that the receiver read. Unusual characters of a message appear as their code point, for example \\u{7}.",
    languages: ["python"],
    classroom: {
      title: "A classroom experiment",
      steps: [
        "Read the first exercise. Write down which share of random phone numbers you expect the receiver to accept.",
        "Write a program that returns one random phone number without testing it. Run 20 games and compare the result with your estimate. In so few games, 0, 1 or 2 wins are all normal.",
        "Now let the program test phone numbers before it returns one. Explain why this changes the result so much, although no key is known.",
        "Run the same idea on the second exercise with strings of 32 characters. Explain why it fails, and what the attacker can still choose.",
        "Send the same message of 3 letters in section 3 and as fragments in section 9. Write down how many phone numbers each mode needs, and what the receiver can check with the extra ones."
      ],
      handIn: "Hand in your two programs, the exported results and your answers to the last three steps."
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: "fte-python-kit.zip", label: "Download the Python kit" },
    exportFilename: "fte-challenge.json",
    onMount: (mounted) => {
      // The shared quick reference says that forge() returns two values. In this lab it returns one text.
      for (const item of mounted.querySelectorAll("#student-python-reference li")) {
        const text = item.textContent ?? "";
        if (text.includes("serialized bytes")) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes("byte format on the card")) item.remove();
      }
      // The shared panel names the box with the printed text like the section around it.
      // Screen readers list both, so give the box a name of its own.
      const printed = mounted.querySelector("#student-output");
      printed?.removeAttribute("aria-labelledby");
      printed?.setAttribute("aria-label", "Printed text");
    }
  });
}
