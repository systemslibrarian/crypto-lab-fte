import { readFileSync } from "node:fs";
import type { StudentGame } from "crypto-lab-hidden-bit/experiments";
import { describe, expect, it } from "vitest";

import { hexToBytes } from "../ff1.ts";
import { prepareDecode } from "../fte.ts";
import {
  INFO_LIMIT,
  MAX_CHARACTERS,
  SETUP,
  TAG_BYTES,
  createSubstitutionGame,
  evaluateSubstitute,
  explainSubstitute,
  formatOf,
  freshInput,
  receive,
  receiveAuthenticated,
  sendMessage,
  showMessage,
  type FreshInput,
  type SentMessage,
  type SubstitutionExercise
} from "./substitution.ts";

interface FixtureGame {
  pattern: string;
  n: number;
  passphrase: string;
  salt: string;
  message: string;
  message_key: string;
  ff1_key: string;
  stego: string;
  root: string;
  sealed: string[];
  cases: { text: string; refusal: string; message: string }[];
  same_message_other_string?: string;
}

/** Values computed with the cryptography package and an FF1 that reproduces the NIST samples. */
const fixture = JSON.parse(
  readFileSync(new URL("../../python/fixtures/substitution.json", import.meta.url), "utf8")
) as Record<SubstitutionExercise, FixtureGame> & {
  accepted_strings: { exercise: SubstitutionExercise; n: number; strings: string; accepted: string }[];
};

const EXERCISES: readonly SubstitutionExercise[] = ["phone-number", "base32-text"];
const LETTERS = "234567abcdefghijklmnopqrstuvwxyz";
/** Each game derives its keys with 600,000 PBKDF2 rounds, which takes about a second on a slow machine. */
const SLOW = 60_000;

const fixtureInput = (exercise: SubstitutionExercise): FreshInput => {
  const { passphrase, salt, message, root } = fixture[exercise];
  return { passphrase, salt: hexToBytes(salt), message, root: hexToBytes(root) };
};

const scenes = new Map<SubstitutionExercise, Promise<SentMessage>>();
/** The two fixture messages, sent once for this whole file. */
const scene = (exercise: SubstitutionExercise): Promise<SentMessage> => {
  let sent = scenes.get(exercise);
  if (!sent) {
    sent = sendMessage(exercise, fixtureInput(exercise));
    scenes.set(exercise, sent);
  }
  return sent;
};

/**
 * A string of the last place of the authenticated message. The salt of the unauthenticated receiver
 * is changed until that receiver opens the string too, so both modes accept it.
 */
async function acceptedByBoth(): Promise<{ sent: SentMessage; text: string }> {
  const original = await scene("phone-number");
  const text = original.sealed[original.sealed.length - 1];
  for (let salt = 0; salt < 256; salt += 1) {
    const sent = { ...original, receiver: { ...original.receiver, salt: new Uint8Array(16).fill(salt) } };
    if ((await receive(text, sent)).message !== null) return { sent, text };
  }
  throw new Error("no salt opens this string");
}

const phoneNumber = (digits: string): string => `(${digits.slice(0, 3)}) ${digits.slice(3, 6)}-${digits.slice(6)}`;
const randomText = (alphabet: string, length: number): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(length)), (byte) => alphabet[byte % alphabet.length]).join("");

/** Ask about strings until the receiver accepts one, as the worked programs do. */
async function askUntilAccepted(game: StudentGame<string>, next: () => string, questions: number): Promise<string> {
  let text = "";
  for (let asked = 0; asked < questions; asked += 1) {
    text = next();
    if ((await game.oracles.receiver_accepts(text)) === true) return text;
  }
  return text;
}

describe("Substitution Challenge", () => {
  it("pins the limits, the formats and what info() discloses", async () => {
    expect([INFO_LIMIT, MAX_CHARACTERS, TAG_BYTES]).toEqual([8, 64, 8]);
    expect(SETUP["phone-number"]).toEqual({ pattern: "\\(\\d{3}\\) \\d{3}-\\d{4}", n: 14, letters: 3, questions: 400 });
    expect(SETUP["base32-text"]).toEqual({ pattern: "[a-z2-7]{1,64}", n: 32, letters: 8, questions: 200 });
    for (const exercise of EXERCISES) {
      const { stego, pattern, n } = fixture[exercise];
      const game = await createSubstitutionGame(exercise, { sent: await scene(exercise) });
      expect(await game.oracles.info([])).toEqual({ stego, pattern, n });
    }
  }, SLOW);

  it("sends the independently computed strings and reads every test string as the fixture says", async () => {
    for (const exercise of EXERCISES) {
      const expected = fixture[exercise];
      const sent = await scene(exercise);
      expect(sent.stego).toBe(expected.stego);
      expect(sent.sealed).toEqual(expected.sealed);
      expect(sent.receiver.keys.messageKeyHex).toBe(expected.message_key);
      expect(await receive(expected.stego, sent)).toEqual({ message: expected.message, refusal: null });
      expect(await receiveAuthenticated(expected.sealed, sent)).toBe(expected.message);
      for (const { text, refusal, message } of expected.cases) {
        expect(await receive(text, sent), text).toEqual(
          refusal === "" ? { message, refusal: null } : { message: null, refusal }
        );
      }
    }
  }, SLOW);

  it("gives the receiver the same keys as the lab's own prepareDecode", async () => {
    const sent = await scene("phone-number");
    const { passphrase, salt } = fixtureInput("phone-number");
    const own = await prepareDecode(passphrase, salt);
    expect(sent.receiver.keys.messageKeyHex).toBe(own.keys.messageKeyHex);
    expect(sent.receiver.keys.ff1KeyBytes).toEqual(own.keys.ff1KeyBytes);
    for (const { text } of fixture["phone-number"].cases) {
      expect(await receive(text, sent)).toEqual(await receive(text, { ...sent, receiver: own }));
    }
  }, SLOW);

  it("is won by asking for an accepted string and never by the control", async () => {
    const phone = await createSubstitutionGame("phone-number");
    const number = await askUntilAccepted(phone, () => phoneNumber(randomText("0123456789", 10)), 400);
    expect(await phone.finish(phone.parseResult(number))).toMatchObject({
      won: true,
      title: "The receiver accepted your substitute"
    });

    const base32 = await createSubstitutionGame("base32-text");
    const short = await askUntilAccepted(base32, () => randomText(LETTERS, 5), 200);
    expect(await base32.finish(base32.parseResult(short))).toMatchObject({ won: true });

    // The control keeps the length that the sender used. One string in 15 million opens.
    const control = await createSubstitutionGame("base32-text");
    const long = Array.from({ length: 200 }, () => randomText(LETTERS, 32));
    expect(await Promise.all(long.map((text) => control.oracles.receiver_accepts(text)))).not.toContain(true);
    expect(await control.finish(control.parseResult(long[0]))).toMatchObject({
      won: false,
      title: "The receiver refused your string"
    });
  }, SLOW);

  it("accepts the exact share of strings that the count predicts", async () => {
    for (const { exercise, n, strings } of fixture.accepted_strings) {
      expect(String(formatOf(exercise).counts[n])).toBe(strings);
    }
    const measured = [
      { exercise: "phone-number", n: 14, next: () => phoneNumber(digits(10, "0123456789")) },
      { exercise: "base32-text", n: 5, next: () => digits(5, LETTERS) }
    ] as const;
    // A fixed sequence that looks random, so this test always sees the same strings.
    let state = 1n;
    function digits(length: number, alphabet: string): string {
      return Array.from({ length }, () => {
        state = (state * 6364136223846793005n + 1442695040888963407n) % 2n ** 64n;
        return alphabet[Number((state >> 40n) % BigInt(alphabet.length))];
      }).join("");
    }
    for (const { exercise, n, next } of measured) {
      const sent = await scene(exercise);
      const row = fixture.accepted_strings.find((entry) => entry.exercise === exercise && entry.n === n)!;
      const share = Number(row.accepted) / Number(row.strings);
      const trials = 600;
      let accepted = 0;
      for (let trial = 0; trial < trials; trial += 100) {
        const readings = await Promise.all(Array.from({ length: 100 }, () => receive(next(), sent)));
        accepted += readings.filter(({ message }) => message !== null).length;
      }
      const spread = Math.sqrt(trials * share * (1 - share));
      expect(Math.abs(accepted - trials * share), `${exercise}: ${accepted}`).toBeLessThan(3 * spread);
    }
  }, SLOW);

  it("draws a new passphrase, salt, message and root key for every game", async () => {
    // Two whole games never send the same string.
    const games = await Promise.all([0, 1].map(() => createSubstitutionGame("phone-number")));
    const [one, other] = await Promise.all(games.map((game) => game.oracles.info([])));
    expect(one).not.toEqual(other);
    for (const exercise of EXERCISES) {
      const [first, second] = [freshInput(exercise), freshInput(exercise)];
      expect(first.passphrase).toMatch(/^[a-z]{24}$/);
      expect(first.message).toMatch(new RegExp(`^[a-z]{${SETUP[exercise].letters}}$`));
      expect([first.salt.length, first.root.length]).toEqual([16, 32]);
      expect(first.passphrase).not.toBe(second.passphrase);
      expect(first.salt).not.toEqual(second.salt);
      expect(first.root).not.toEqual(second.root);
    }
    // Three equal messages of three letters in a row happen once in 300 million runs.
    const messages = [0, 1, 2].map(() => freshInput("phone-number").message);
    expect(new Set(messages).size).toBeGreaterThan(1);
  }, SLOW);

  it("needs an accepted string, a different message and an authenticated refusal, each on its own", async () => {
    const conditions = async (text: string, sent: SentMessage): Promise<unknown> => {
      const { accepted, differentMessage, authenticatedRefuses, won } = await evaluateSubstitute(text, sent);
      return { accepted, differentMessage, authenticatedRefuses, won };
    };
    const all = { accepted: true, differentMessage: true, authenticatedRefuses: true, won: true };

    for (const exercise of EXERCISES) {
      const sent = await scene(exercise);
      const { cases, stego } = fixture[exercise];
      for (const { text, refusal } of cases) {
        expect(await conditions(text, sent), text).toEqual(refusal === "" ? all : { ...all, accepted: false, won: false });
      }
      expect(await conditions(stego, sent)).toEqual({ ...all, differentMessage: false, won: false });
    }
    // Another string can carry the original message, and that is still not a win.
    const other = fixture["base32-text"].same_message_other_string!;
    expect(await conditions(other, await scene("base32-text"))).toEqual({ ...all, differentMessage: false, won: false });
    // The last fragment is genuine in the last place only.
    const { sent, text } = await acceptedByBoth();
    expect(await conditions(text, sent)).toEqual({ ...all, authenticatedRefuses: false, won: false });
  }, SLOW);

  it("names the first thing that went wrong in plain words", async () => {
    const explain = async (text: string, sent: SentMessage, asked = 7): Promise<string> => {
      const { title, detail } = explainSubstitute(await evaluateSubstitute(text, sent), text, sent, asked);
      return `${title}: ${detail}`;
    };
    const phone = await scene("phone-number");
    const base32 = await scene("base32-text");
    const [opened, , noFrame, noText] = fixture["phone-number"].cases.map(({ text }) => text);

    expect(await explain(opened, phone)).toBe(
      "The receiver accepted your substitute: The sender sent \"fte\", but the receiver read \"=\\u{17}\\u{274}\". " +
        "Your program tested 7 strings. The authenticated mode sends 5 phone numbers, and it refused your string in place of each of them."
    );
    expect(await explain(fixture["base32-text"].cases[0].text, base32, 1)).toContain(
      "Your program tested 1 string. The authenticated mode refused your string."
    );
    expect(await explain("(555) 123-456", phone)).toContain("refused your string: It does not match the pattern");
    expect(await explain("(abc) def-ghij", phone)).toContain("does not match the pattern");
    expect(await explain("abc", base32)).toContain("It has 3 characters. Only 32,768 strings of this length match the pattern");
    expect(await explain("abc", base32)).toContain("fewer than 1,000,000");
    expect(await explain("a", base32)).toContain("It has 1 character. Only 32 strings of this length");
    expect(await explain(noFrame, phone)).toContain("do not start with the frame byte 0x01");
    expect(await explain(noText, phone)).toContain("not valid UTF-8 text");
    expect(await explain(phone.stego, phone)).toContain('read the original message: It read "fte", which is the message that was sent');
    const both = await acceptedByBoth();
    expect(await explain(both.text, both.sent)).toContain("Both modes accepted your string");
    expect(showMessage('a b~"\u0000\u007f\u00e9\u{1f600}')).toBe('"a b~"\\u{0}\\u{7f}\\u{e9}\\u{1f600}"');
  }, SLOW);

  it("answers True only when the receiver opens the string, and counts every question", async () => {
    const sent = await scene("base32-text");
    const { cases, stego } = fixture["base32-text"];
    const game = await createSubstitutionGame("base32-text", { sent });
    for (const { text, refusal } of cases) expect(await game.oracles.receiver_accepts(text), text).toBe(refusal === "");
    expect(await game.oracles.receiver_accepts(stego)).toBe(true);
    expect(await game.oracles.receiver_accepts("not base32!")).toBe(false);
    for (let asked = cases.length + 2; asked < 200; asked += 1) await game.oracles.receiver_accepts("abc");
    await expect(game.oracles.receiver_accepts("abc")).rejects.toThrow(/allows 200 oracle calls.*call number 201/);
    await expect(game.oracles.receiver_accepts("abc")).rejects.toThrow(/ended/);
  }, SLOW);

  it("stops the game on a wrong type, a wrong length, an argument to info() or too many calls", async () => {
    const sent = await scene("phone-number");
    const newGame = (): Promise<StudentGame<string>> => createSubstitutionGame("phone-number", { sent });
    const game = await newGame();
    expect(game.parseResult("a".repeat(64))).toHaveLength(64);
    expect(() => game.parseResult(new Uint8Array(3))).toThrow(/forge\(oracle\) must return one text string.*decode\("ascii"\)/);
    for (const wrong of [7, null, true, ["a", "b"], { message: "a", tag: "b" }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return one text string, for example/);
    }
    expect(() => game.parseResult("")).toThrow(/1 to 64 characters, but this one has 0/);
    expect(() => game.parseResult("a".repeat(65))).toThrow(/1 to 64 characters, but this one has 65/);

    for (const wrong of [[], ["(555) 123-4567", "(555) 123-4568"], 7, new Uint8Array(14), "", "a".repeat(65)]) {
      await expect((await newGame()).oracles.receiver_accepts(wrong)).rejects.toThrow(/receiver_accepts\(text\) needs one text string/);
    }
    for (const wrong of ["text", null, 0, ["a", "b"], {}]) {
      await expect((await newGame()).oracles.info(wrong)).rejects.toThrow(/nothing between the parentheses/);
    }
    const busy = await newGame();
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info([])).rejects.toThrow(/at most 8 calls/);
  }, SLOW);

  it("records the strings, the messages and both decisions with the result", async () => {
    const sent = await scene("phone-number");
    const [{ text, message }] = fixture["phone-number"].cases;
    const game = await createSubstitutionGame("phone-number", { sent });
    await game.oracles.info([]);
    await game.oracles.receiver_accepts(text);
    expect((await game.finish(game.parseResult(text))).record).toEqual({
      exercise: "phone-number",
      sent_string: sent.stego,
      sent_message: "fte",
      returned_string: text,
      strings_tested: 1,
      receiver: "accept",
      refusal: "",
      message_read: message,
      different_message: true,
      authenticated_mode: "refuse"
    });
  }, SLOW);
});
