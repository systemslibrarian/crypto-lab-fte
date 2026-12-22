/**
 * Challenge game: replace the stego string of the unauthenticated mode.
 *
 * Every game encodes a new message with the lab's own `encode`. The student receives the stego
 * string, but no key, and may ask whether the receiver accepts a string. The student returns one
 * string, and the lab's own `decodeWith` opens it.
 *
 * The same message is also sealed with the lab's authenticated mode. That mode has to refuse the
 * student's string. Nothing here re-implements a cipher, the ranking or the format.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue
} from "crypto-lab-hidden-bit/experiments";

import { AuthError, open, seal, type TagBytes } from "../aead.ts";
import { MIN_DOMAIN_SIZE, hexToBytes, importFf1Key } from "../ff1.ts";
import { openFragments, sealFragments } from "../frag.ts";
import {
  FormatError,
  compileFormat,
  decodeWith,
  encode,
  type CompiledFormat,
  type EncodeResult,
  type PreparedDecode
} from "../fte.ts";
import { randomSalt } from "../keys.ts";
import { tracePath } from "../pathtrace.ts";
import { ROOT_BYTES } from "../schedule.ts";
import { classifyFailure } from "../substitute.ts";

export type SubstitutionExercise = "phone-number" | "base32-text";

export interface ExerciseSetup {
  readonly pattern: string;
  /** The length of the string that the sender makes. */
  readonly n: number;
  /** The message is this many random letters. */
  readonly letters: number;
  /** How many strings a program may test with `receiver_accepts` in one game. */
  readonly questions: number;
}

export const SETUP: Readonly<Record<SubstitutionExercise, ExerciseSetup>> = {
  "phone-number": { pattern: "\\(\\d{3}\\) \\d{3}-\\d{4}", n: 14, letters: 3, questions: 400 },
  "base32-text": { pattern: "[a-z2-7]{1,64}", n: 32, letters: 8, questions: 200 }
};

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** The longest text that the receiver takes. Both patterns stay inside it. */
export const MAX_CHARACTERS = 64;
/** The authenticated mode carries a 64-bit tag. */
export const TAG_BYTES: TagBytes = 8;
/** The authenticated receiver tries this many counters, as in section 9 of the page. */
const WINDOW = 16;

/** Everything that is new in a game. Tests pass fixed values instead. */
export interface FreshInput {
  readonly passphrase: string;
  readonly salt: Uint8Array;
  readonly message: string;
  /** The root key of the authenticated mode. */
  readonly root: Uint8Array;
}

/** One message, sent in both modes. */
export interface SentMessage {
  readonly exercise: SubstitutionExercise;
  readonly format: CompiledFormat;
  readonly message: string;
  /** What the unauthenticated mode sends. */
  readonly stego: string;
  /** What the unauthenticated receiver knows. */
  readonly receiver: PreparedDecode;
  readonly root: Uint8Array;
  /** What the authenticated mode sends: several phone numbers, or one base32 text. */
  readonly sealed: readonly string[];
}

/** Why the unauthenticated receiver refused a string. */
export type Refusal = "not-in-format" | "too-few-strings" | "frame-byte" | "utf-8";

export interface Reading {
  /** The text that the receiver read, or null when it refused the string. */
  readonly message: string | null;
  readonly refusal: Refusal | null;
}

/** The three win conditions, each decided on its own. */
export interface SubstitutionEvaluation extends Reading {
  /** The unauthenticated receiver opened the string without an error. */
  readonly accepted: boolean;
  /** The receiver read something other than the message that was sent. */
  readonly differentMessage: boolean;
  /** The authenticated mode refused the string in every place where the student could put it. */
  readonly authenticatedRefuses: boolean;
  readonly won: boolean;
}

const compiled = new Map<string, CompiledFormat>();

/** Compile each pattern once. The result holds no secret and no state of a game. */
export function formatOf(exercise: SubstitutionExercise): CompiledFormat {
  const { pattern } = SETUP[exercise];
  let format = compiled.get(pattern);
  if (!format) {
    format = compileFormat(pattern);
    compiled.set(pattern, format);
  }
  return format;
}

function randomLetters(count: number): string {
  const letters = "abcdefghijklmnopqrstuvwxyz";
  let text = "";
  while (text.length < count) {
    const byte = globalThis.crypto.getRandomValues(new Uint8Array(1))[0];
    // 234 = 9 * 26, so every letter is equally likely.
    if (byte < 234) text += letters[byte % 26];
  }
  return text;
}

/** A new passphrase, salt, message and root key. */
export function freshInput(exercise: SubstitutionExercise): FreshInput {
  return {
    passphrase: randomLetters(24),
    salt: randomSalt(),
    message: randomLetters(SETUP[exercise].letters),
    root: globalThis.crypto.getRandomValues(new Uint8Array(ROOT_BYTES))
  };
}

/**
 * What the receiver derives from the passphrase and the salt. `encode` has just derived the same
 * keys, so they are taken from its trace. Deriving them again would double the waiting time.
 */
async function receiverKeys(sent: EncodeResult): Promise<PreparedDecode> {
  const { messageKeyHex, ff1KeyHex } = sent.trace;
  const ff1KeyBytes = hexToBytes(ff1KeyHex);
  const messageKey = await globalThis.crypto.subtle.importKey(
    "raw",
    hexToBytes(messageKeyHex) as Uint8Array<ArrayBuffer>,
    { name: "AES-CTR" },
    false,
    ["encrypt", "decrypt"]
  );
  return {
    keys: { messageKey, ff1KeyBytes, messageKeyHex },
    ff1Key: await importFf1Key(ff1KeyBytes),
    salt: sent.salt
  };
}

/** Send one message in both of the lab's modes. */
export async function sendMessage(exercise: SubstitutionExercise, input: FreshInput): Promise<SentMessage> {
  const { message, passphrase, salt, root } = input;
  const { n } = SETUP[exercise];
  const format = formatOf(exercise);
  const sent = await encode({ format, n, message, passphrase, salt });
  const sealed =
    exercise === "phone-number"
      ? (await sealFragments({ format, n, root, baseCounter: 0, message, tagBytes: TAG_BYTES })).strings
      : [(await seal({ format, n, root, counter: 0, message, tagBytes: TAG_BYTES })).stego];
  return { exercise, format, message, stego: sent.stego, receiver: await receiverKeys(sent), root, sealed };
}

/** Give one string to the unauthenticated receiver. */
export async function receive(text: string, sent: SentMessage): Promise<Reading> {
  const { format, receiver } = sent;
  try {
    return { message: (await decodeWith(format, text, receiver)).message, refusal: null };
  } catch (error) {
    const refused = (refusal: Refusal): Reading => ({ message: null, refusal });
    if (!tracePath(format.dfa, text).accepted) return refused("not-in-format");
    if (format.counts[text.length] < MIN_DOMAIN_SIZE) return refused("too-few-strings");
    if (!(error instanceof FormatError)) throw error;
    return refused(classifyFailure(error.message) === "rejected-frame" ? "frame-byte" : "utf-8");
  }
}

/** Give strings to the receiver of the authenticated mode. The result is null when it refuses them. */
export async function receiveAuthenticated(strings: readonly string[], sent: SentMessage): Promise<string | null> {
  const { exercise, format, root } = sent;
  try {
    const opened =
      exercise === "phone-number"
        ? await openFragments(format, [...strings], root, 0, TAG_BYTES, WINDOW)
        : await open(format, strings[0], root, 0, TAG_BYTES, WINDOW);
    return opened.message;
  } catch (error) {
    if (!(error instanceof AuthError)) throw error;
    return null;
  }
}

/** Open the returned string in both modes and decide each win condition. */
export async function evaluateSubstitute(text: string, sent: SentMessage): Promise<SubstitutionEvaluation> {
  const reading = await receive(text, sent);
  const openedAt = await Promise.all(
    sent.sealed.map((_, place) =>
      receiveAuthenticated(sent.sealed.map((original, index) => (index === place ? text : original)), sent)
    )
  );
  const accepted = reading.message !== null;
  const differentMessage = reading.message !== sent.message;
  const authenticatedRefuses = openedAt.every((message) => message === null);
  return {
    ...reading,
    accepted,
    differentMessage,
    authenticatedRefuses,
    won: accepted && differentMessage && authenticatedRefuses
  };
}

/** Show a message in quotation marks. Unusual characters appear as their code point, like \u{7}. */
export function showMessage(message: string): string {
  const shown = Array.from(message, (character) => {
    const code = character.codePointAt(0) as number;
    return code >= 0x20 && code < 0x7f ? character : `\\u{${code.toString(16)}}`;
  });
  return `"${shown.join("")}"`;
}

const REFUSED = "The receiver refused your string";

/** Say what happened in plain words, naming the first condition that failed. */
export function explainSubstitute(
  result: SubstitutionEvaluation,
  text: string,
  sent: SentMessage,
  asked: number
): { readonly title: string; readonly detail: string } {
  if (result.refusal === "not-in-format") {
    return { title: REFUSED, detail: "It does not match the pattern, so the receiver did not decrypt it." };
  }
  if (result.refusal === "too-few-strings") {
    const count = sent.format.counts[text.length].toLocaleString("en-US");
    return {
      title: REFUSED,
      detail: `It has ${text.length} ${text.length === 1 ? "character" : "characters"}. Only ${count} strings of this length match the pattern, and this lab does not encrypt with fewer than ${MIN_DOMAIN_SIZE.toLocaleString("en-US")}.`
    };
  }
  if (result.refusal === "frame-byte") {
    return {
      title: REFUSED,
      detail: "It matches the pattern, but the decrypted bytes do not start with the frame byte 0x01."
    };
  }
  if (result.refusal === "utf-8") {
    return {
      title: REFUSED,
      detail: "It matches the pattern and the frame byte is right, but the decrypted message is not valid UTF-8 text."
    };
  }
  const read = showMessage(result.message as string);
  if (!result.differentMessage) {
    return {
      title: "The receiver read the original message",
      detail: `It read ${read}, which is the message that was sent. Return a string that opens to a different message.`
    };
  }
  if (!result.authenticatedRefuses) {
    return {
      title: "Both modes accepted your string",
      detail: "The attack must work only against the unauthenticated mode. The authenticated mode has to refuse the same string."
    };
  }
  const places = sent.sealed.length;
  return {
    title: "The receiver accepted your substitute",
    detail:
      `The sender sent ${showMessage(sent.message)}, but the receiver read ${read}. ` +
      `Your program tested ${asked} ${asked === 1 ? "string" : "strings"}. ` +
      (places === 1
        ? "The authenticated mode refused your string."
        : `The authenticated mode sends ${places} phone numbers, and it refused your string in place of each of them.`)
  };
}

/** The same rules for a tested string and for the answer. A broken rule ends the game as an error. */
function readText(raw: unknown, wanted: string): string {
  if (raw instanceof Uint8Array) {
    throw new Error(`${wanted}, but this is a bytes value. Use .decode("ascii") to turn it into text.`);
  }
  if (typeof raw !== "string") throw new Error(`${wanted}, for example the "stego" value from oracle.info().`);
  if (raw.length < 1 || raw.length > MAX_CHARACTERS) {
    throw new Error(`${wanted} of 1 to ${MAX_CHARACTERS} characters, but this one has ${raw.length}.`);
  }
  return raw;
}

export interface SubstitutionOptions {
  /** A fixed message for tests. Real games always send a new one. */
  readonly sent?: SentMessage;
}

/** One fresh game for the browser Challenge. */
export async function createSubstitutionGame(
  exercise: SubstitutionExercise,
  options: SubstitutionOptions = {}
): Promise<StudentGame<string>> {
  const sent = options.sent ?? (await sendMessage(exercise, freshInput(exercise)));
  const { pattern, n, questions } = SETUP[exercise];
  const info: WireValue = { stego: sent.stego, pattern, n };

  return createBudgetedGame<string>({
    budget: questions,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          // A call without an argument arrives as an empty list.
          const empty = Array.isArray(argument) && argument.length === 0;
          if (!empty) throw new Error("Call oracle.info() with nothing between the parentheses.");
          return info;
        }
      },
      receiver_accepts: {
        counted: true,
        async run(argument: unknown): Promise<WireValue> {
          const text = readText(argument, "oracle.receiver_accepts(text) needs one text string");
          return (await receive(text, sent)).message !== null;
        }
      }
    },
    parseResult: (raw) => readText(raw, "forge(oracle) must return one text string"),
    async judge(text, log): Promise<KitJudgement> {
      const asked = log.filter((entry) => entry.counted).length;
      const result = await evaluateSubstitute(text, sent);
      return {
        won: result.won,
        ...explainSubstitute(result, text, sent, asked),
        record: {
          exercise,
          sent_string: sent.stego,
          sent_message: sent.message,
          returned_string: text,
          strings_tested: asked,
          receiver: result.accepted ? "accept" : "refuse",
          refusal: result.refusal ?? "",
          message_read: result.message ?? "",
          different_message: result.differentMessage,
          authenticated_mode: result.authenticatedRefuses ? "refuse" : "accept"
        }
      };
    }
  });
}
