import {
  createBudgetedGame,
  readBytes,
  type KitJudgement,
  type KitLogEntry,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { aeadSeal } from '../hpke/aead.js';
import { bytesToHex, equalBytes, randomBytes, utf8 } from '../hpke/bytes.js';
import {
  AEAD_AES_128_GCM,
  AEAD_NK,
  KEM_SUITE_ID,
  MODE_AUTH,
  NH,
  NN,
  NPK,
  NSK,
  NT,
  hpkeSuiteId,
} from '../hpke/consts.js';
import {
  deriveKeyPair,
  dhSharedSecret,
  generateKeyPair,
  publicKeyOf,
  type KeyPair,
} from '../hpke/dhkem.js';
import { setupRecipient } from '../hpke/hpke.js';
import { labeledExpand, labeledExtract } from '../hpke/kdf.js';

export const INFO_BUDGET = 1;
export const PRIMITIVE_BUDGET = 11;
export const DERIVE_PUBLIC_CALLS = 1;
export const DH_CALLS = 2;
export const EXTRACT_CALLS = 4;
export const EXPAND_CALLS = 3;
export const SEAL_CALLS = 1;
export const RANDOM_FORGERY_BASELINE = '2^-128';

const HPKE_SUITE_ID = hpkeSuiteId(AEAD_AES_128_GCM);

export interface AuthKciInfo {
  readonly recipient_private_key: Uint8Array;
  readonly recipient_public_key: Uint8Array;
  readonly sender_public_key: Uint8Array;
  readonly kem_suite_id: Uint8Array;
  readonly hpke_suite_id: Uint8Array;
  readonly mode: number;
  readonly aead: string;
  readonly info: Uint8Array;
  readonly aad: Uint8Array;
  readonly plaintext: Uint8Array;
  readonly forge_ikm: Uint8Array;
  readonly enc_bytes: number;
  readonly tag_bytes: number;
  readonly primitive_budget: number;
  readonly sender_private_key_disclosed: boolean;
  readonly call_plan: string;
}

export interface AuthKciOptions {
  readonly recipient?: KeyPair;
  readonly sender?: KeyPair;
  readonly info?: Uint8Array;
  readonly aad?: Uint8Array;
  readonly plaintext?: Uint8Array;
  readonly forgeIkm?: Uint8Array;
}

export interface AuthForgeryAnswer {
  readonly enc: Uint8Array;
  readonly ciphertext: Uint8Array;
}

export interface AuthForgeryEvaluation {
  readonly authOpened: boolean;
  readonly exactPlaintext: boolean;
  readonly derivedEncReturned: boolean;
  readonly sealedCiphertextReturned: boolean;
  readonly exactPrimitivePlan: boolean;
  readonly infoCalls: number;
  readonly countedCalls: number;
  readonly won: boolean;
}

function noArgument(argument: unknown): boolean {
  return argument === null
    || argument === undefined
    || (Array.isArray(argument) && argument.length === 0);
}

function copyKeyPair(pair: KeyPair, where: string): KeyPair {
  const sk = readBytes(pair.sk, `${where} private key`, { exact: NSK });
  const pk = readBytes(pair.pk, `${where} public key`, { exact: NPK });
  if (!equalBytes(publicKeyOf(sk), pk)) {
    throw new Error(`${where} public key does not match its private key.`);
  }
  return { sk, pk };
}

function copyBounded(value: Uint8Array, where: string, max = 512): Uint8Array {
  return readBytes(value, where, { max });
}

/** What arrived, in the words of the student's Python program. */
function describe(value: unknown): string {
  if (value === null || value === undefined) return 'None';
  if (typeof value === 'boolean') return 'True or False';
  if (typeof value === 'number') return 'a number';
  if (typeof value === 'string') return 'text';
  return 'a dict';
}

/** Bytes from the student's program; a list of whole numbers 0-255 is read as bytes too.
 * python/oracle.py has the same checks and words, and python/fixtures/decisions.json holds both to them. */
function studentBytes(value: unknown, where: string, rule: { readonly exact: number } | { readonly max: number }): Uint8Array {
  if (!(value instanceof Uint8Array) && !Array.isArray(value)) {
    throw new TypeError(`${where} must be bytes, but it is ${describe(value)}.`);
  }
  const items: ArrayLike<unknown> = value;
  const bytes = new Uint8Array(items.length);
  for (let index = 0; index < items.length; index += 1) {
    const item = items[index];
    if (typeof item !== 'number' || !Number.isInteger(item) || item < 0 || item > 255) {
      throw new TypeError(`${where} must be bytes, but item ${index} of the list is not a whole number from 0 to 255.`);
    }
    bytes[index] = item;
  }
  if ('exact' in rule && bytes.length !== rule.exact) {
    throw new Error(`${where} must be exactly ${rule.exact} bytes, but it has ${bytes.length}.`);
  }
  if ('max' in rule && bytes.length > rule.max) {
    throw new Error(`${where} may have at most ${rule.max} bytes, but it has ${bytes.length}.`);
  }
  return bytes;
}

/** The one dict that an oracle method takes, with exactly the named keys. */
function callRecord(argument: unknown, method: string, keys: readonly string[]): Record<string, unknown> {
  const rule = `oracle.${method} needs one dict with exactly these keys: ${keys.join(', ')}.`;
  if (!argument || typeof argument !== 'object' || Array.isArray(argument) || argument instanceof Uint8Array) {
    throw new TypeError(rule);
  }
  const sent = Object.keys(argument);
  const missing = keys.filter((key) => !sent.includes(key));
  const extra = sent.filter((key) => !keys.includes(key));
  if (missing.length > 0 || extra.length > 0) {
    throw new TypeError([
      rule,
      ...(missing.length > 0 ? [`Missing: ${missing.join(', ')}.`] : []),
      ...(extra.length > 0 ? [`Unexpected: ${extra.join(', ')}.`] : []),
    ].join(' '));
  }
  return argument as Record<string, unknown>;
}

function sameSuite(actual: Uint8Array, expected: Uint8Array, method: string, label: string): void {
  if (!equalBytes(actual, expected)) {
    const name = expected === KEM_SUITE_ID ? 'kem_suite_id' : 'hpke_suite_id';
    throw new Error(`oracle.${method}: the label ${label} needs the suite_id info["${name}"].`);
  }
}

function exactCallPlan(log: readonly KitLogEntry[]): boolean {
  const count = (method: string): number => log.filter((entry) => entry.method === method).length;
  return count('info') === INFO_BUDGET
    && count('derive_public') === DERIVE_PUBLIC_CALLS
    && count('dh') === DH_CALLS
    && count('labeled_extract') === EXTRACT_CALLS
    && count('labeled_expand') === EXPAND_CALLS
    && count('aead_seal') === SEAL_CALLS
    && log.filter((entry) => entry.counted).length === PRIMITIVE_BUDGET;
}

function firstOutput(log: readonly KitLogEntry[], method: string): Uint8Array | null {
  const entry = log.find((candidate) => candidate.method === method);
  return entry?.output instanceof Uint8Array ? entry.output : null;
}

export async function evaluateAuthKciForgery(
  answer: AuthForgeryAnswer,
  recipient: KeyPair,
  senderPublicKey: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
  log: readonly KitLogEntry[],
): Promise<AuthForgeryEvaluation> {
  let authOpened = false;
  let exactPlaintext = false;
  try {
    const setup = setupRecipient({
      mode: MODE_AUTH,
      aeadId: AEAD_AES_128_GCM,
      enc: answer.enc,
      skR: recipient.sk,
      pkS: senderPublicKey,
      info,
    });
    const opened = await setup.context.open(aad, answer.ciphertext);
    authOpened = true;
    exactPlaintext = equalBytes(opened.pt, plaintext);
  } catch {
    authOpened = false;
    exactPlaintext = false;
  }

  const derivedEnc = firstOutput(log, 'derive_public');
  const sealedCiphertext = firstOutput(log, 'aead_seal');
  const derivedEncReturned = derivedEnc !== null && equalBytes(derivedEnc, answer.enc);
  const sealedCiphertextReturned = sealedCiphertext !== null
    && equalBytes(sealedCiphertext, answer.ciphertext);
  const infoCalls = log.filter((entry) => entry.method === 'info').length;
  const countedCalls = log.filter((entry) => entry.counted).length;
  const exactPrimitivePlan = exactCallPlan(log);
  return {
    authOpened,
    exactPlaintext,
    derivedEncReturned,
    sealedCiphertextReturned,
    exactPrimitivePlan,
    infoCalls,
    countedCalls,
    won: authOpened
      && exactPlaintext
      && derivedEncReturned
      && sealedCiphertextReturned
      && exactPrimitivePlan,
  };
}

const ANSWER_RULE = 'forge(oracle) must return exactly the tuple (enc, ciphertext).';

/** The Python runner sends a tuple of two bytes values as { message, tag }, and a list as an array. */
function parseAnswer(raw: unknown, plaintextLength: number): AuthForgeryAnswer {
  let values: readonly unknown[];
  if (Array.isArray(raw)) values = raw;
  else if (raw && typeof raw === 'object' && Object.keys(raw).sort().join() === 'message,tag') {
    const pair = raw as Record<string, unknown>;
    values = [pair.message, pair.tag];
  } else throw new Error(ANSWER_RULE);
  if (values.length !== 2) throw new Error(ANSWER_RULE);
  return {
    enc: studentBytes(values[0], 'The returned enc', { exact: NPK }),
    ciphertext: studentBytes(values[1], 'The returned ciphertext', { exact: plaintextLength + NT }),
  };
}

export function createAuthKciChallenge(options: AuthKciOptions = {}): StudentGame<AuthForgeryAnswer> {
  const recipient = copyKeyPair(options.recipient ?? generateKeyPair(), 'Recipient');
  const sender = copyKeyPair(options.sender ?? generateKeyPair(), 'Sender');
  const suffix = bytesToHex(randomBytes(8));
  const info = options.info === undefined
    ? utf8(`hpke-envelope/challenge/v1/${suffix}`)
    : copyBounded(options.info, 'info');
  const aad = options.aad === undefined
    ? utf8(`claimed-sender=Sara;recipient=Ravi;context=${suffix}`)
    : copyBounded(options.aad, 'AAD');
  const plaintext = options.plaintext === undefined
    ? utf8(`approved transfer ${suffix}`)
    : copyBounded(options.plaintext, 'plaintext', 4096);
  if (plaintext.length === 0) throw new Error('Chosen plaintext must not be empty.');
  const forgeIkm = options.forgeIkm === undefined
    ? randomBytes(NSK)
    : readBytes(options.forgeIkm, 'forge IKM', { exact: NSK });

  const publicInfo: AuthKciInfo = {
    recipient_private_key: recipient.sk.slice(),
    recipient_public_key: recipient.pk.slice(),
    sender_public_key: sender.pk.slice(),
    kem_suite_id: KEM_SUITE_ID.slice(),
    hpke_suite_id: HPKE_SUITE_ID.slice(),
    mode: MODE_AUTH,
    aead: 'AES-128-GCM',
    info: info.slice(),
    aad: aad.slice(),
    plaintext: plaintext.slice(),
    forge_ikm: forgeIkm.slice(),
    enc_bytes: NPK,
    tag_bytes: NT,
    primitive_budget: PRIMITIVE_BUDGET,
    sender_private_key_disclosed: false,
    call_plan: 'derive_public ×1; dh ×2; labeled_extract ×4; labeled_expand ×3; aead_seal ×1',
  };

  return createBudgetedGame<AuthForgeryAnswer>({
    budget: PRIMITIVE_BUDGET,
    publicLimit: INFO_BUDGET,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!noArgument(argument)) throw new TypeError('Call oracle.info() with no argument.');
          return publicInfo as unknown as WireValue;
        },
      },
      derive_public: {
        counted: true,
        run(argument: unknown): WireValue {
          const ikm = studentBytes(argument, 'oracle.derive_public: ikm', { exact: NSK });
          return deriveKeyPair(ikm).pk;
        },
      },
      dh: {
        counted: true,
        run(argument: unknown): WireValue {
          const record = callRecord(argument, 'dh', ['private_key', 'public_key']);
          const privateKey = studentBytes(record.private_key, 'oracle.dh: private_key', { exact: NSK });
          const publicKey = studentBytes(record.public_key, 'oracle.dh: public_key', { exact: NPK });
          try {
            return dhSharedSecret(privateKey, publicKey);
          } catch {
            // With both lengths checked, X25519 can only refuse a public key of small order.
            throw new Error('oracle.dh: this public_key gives an all-zero shared secret, which RFC 9180 says to refuse.');
          }
        },
      },
      labeled_extract: {
        counted: true,
        run(argument: unknown): WireValue {
          const record = callRecord(argument, 'labeled_extract', ['suite_id', 'salt', 'label', 'ikm']);
          const suiteId = studentBytes(record.suite_id, 'oracle.labeled_extract: suite_id', { max: 16 });
          const salt = studentBytes(record.salt, 'oracle.labeled_extract: salt', { max: NH });
          const ikm = studentBytes(record.ikm, 'oracle.labeled_extract: ikm', { max: 512 });
          const label = record.label;
          if (label === 'eae_prk') sameSuite(suiteId, KEM_SUITE_ID, 'labeled_extract', label);
          else if (label === 'psk_id_hash' || label === 'info_hash' || label === 'secret') {
            sameSuite(suiteId, HPKE_SUITE_ID, 'labeled_extract', label);
          } else {
            throw new Error('oracle.labeled_extract: label must be "eae_prk", "psk_id_hash", "info_hash" or "secret".');
          }
          return labeledExtract(suiteId, salt, label, ikm);
        },
      },
      labeled_expand: {
        counted: true,
        run(argument: unknown): WireValue {
          const record = callRecord(argument, 'labeled_expand', ['suite_id', 'prk', 'label', 'info', 'length']);
          const suiteId = studentBytes(record.suite_id, 'oracle.labeled_expand: suite_id', { max: 16 });
          const prk = studentBytes(record.prk, 'oracle.labeled_expand: prk', { exact: NH });
          const expandInfo = studentBytes(record.info, 'oracle.labeled_expand: info', { max: 512 });
          const { label, length } = record;
          const expected = label === 'shared_secret'
            ? { suite: KEM_SUITE_ID, length: NH }
            : label === 'key'
              ? { suite: HPKE_SUITE_ID, length: AEAD_NK[AEAD_AES_128_GCM] }
              : label === 'base_nonce'
                ? { suite: HPKE_SUITE_ID, length: NN }
                : null;
          if (expected === null || typeof label !== 'string') {
            throw new Error('oracle.labeled_expand: label must be "shared_secret", "key" or "base_nonce".');
          }
          sameSuite(suiteId, expected.suite, 'labeled_expand', label);
          if (length !== expected.length) {
            throw new Error(`oracle.labeled_expand: the label ${label} needs length ${expected.length}.`);
          }
          return labeledExpand(suiteId, prk, label, expandInfo, expected.length);
        },
      },
      aead_seal: {
        counted: true,
        async run(argument: unknown): Promise<WireValue> {
          const record = callRecord(argument, 'aead_seal', ['key', 'nonce', 'aad', 'plaintext']);
          const key = studentBytes(record.key, 'oracle.aead_seal: key', { exact: AEAD_NK[AEAD_AES_128_GCM] });
          const nonce = studentBytes(record.nonce, 'oracle.aead_seal: nonce', { exact: NN });
          const sealAad = studentBytes(record.aad, 'oracle.aead_seal: aad', { max: 512 });
          const sealPlaintext = studentBytes(record.plaintext, 'oracle.aead_seal: plaintext', { max: 4096 });
          return aeadSeal(AEAD_AES_128_GCM, key, nonce, sealAad, sealPlaintext);
        },
      },
    },
    parseResult(raw: unknown): AuthForgeryAnswer {
      return parseAnswer(raw, plaintext.length);
    },
    async judge(answer: AuthForgeryAnswer, log: readonly KitLogEntry[]): Promise<KitJudgement> {
      const result = await evaluateAuthKciForgery(
        answer,
        recipient,
        sender.pk,
        info,
        aad,
        plaintext,
        log,
      );
      return {
        won: result.won,
        title: result.won ? 'Forgery accepted' : 'Forgery not accepted',
        detail: result.won
          ? 'The recipient opened your ciphertext in Auth mode as a message from the sender and got the chosen plaintext. Your program never had the sender’s private key skS.'
          : !result.authOpened
            ? 'The recipient refused (enc, ciphertext). In Auth mode it opens only a ciphertext sealed with the key and nonce that it computes itself from enc, skR, pkS and info, and with the same aad.'
            : !result.exactPlaintext
              ? 'The recipient opened your ciphertext, but the message inside is not the chosen plaintext.'
              : !result.derivedEncReturned
                ? 'The recipient accepted your forgery, but this game needs the enc that your derive_public call returned.'
                : !result.sealedCiphertextReturned
                  ? 'The recipient accepted your forgery, but this game needs the ciphertext that your aead_seal call returned.'
                  : `The recipient accepted your forgery, but this game needs one info call and exactly the ${PRIMITIVE_BUDGET} planned calls.`,
        record: {
          auth_opened: result.authOpened,
          exact_plaintext: result.exactPlaintext,
          returned_derived_enc: result.derivedEncReturned,
          returned_sealed_ciphertext: result.sealedCiphertextReturned,
          exact_primitive_plan: result.exactPrimitivePlan,
          info_calls: result.infoCalls,
          counted_calls: result.countedCalls,
          primitive_budget: PRIMITIVE_BUDGET,
          sender_private_key_disclosed: false,
          random_tag_baseline: RANDOM_FORGERY_BASELINE,
        },
      };
    },
  });
}

