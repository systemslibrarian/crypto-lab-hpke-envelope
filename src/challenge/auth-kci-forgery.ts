import {
  createBudgetedGame,
  readBytes,
  readRecord,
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

function sameSuite(actual: Uint8Array, expected: Uint8Array, where: string): void {
  if (!equalBytes(actual, expected)) throw new Error(`${where} is not the published RFC 9180 suite identifier.`);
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

function parseAnswer(raw: unknown, plaintextLength: number): AuthForgeryAnswer {
  const values = Array.isArray(raw) && raw.length === 2
    ? raw
    : (() => {
        try {
          const adapted = readRecord(raw, ['message', 'tag']);
          return [adapted.message, adapted.tag];
        } catch {
          throw new Error('forge(oracle) must return exactly the tuple (enc, ciphertext).');
        }
      })();
  return {
    enc: readBytes(values[0], 'forge(oracle) enc', { exact: NPK }),
    ciphertext: readBytes(values[1], 'forge(oracle) ciphertext', { exact: plaintextLength + NT }),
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
          const ikm = readBytes(argument, 'oracle.derive_public(ikm)', { exact: NSK });
          return deriveKeyPair(ikm).pk;
        },
      },
      dh: {
        counted: true,
        run(argument: unknown): WireValue {
          const record = readRecord(argument, ['private_key', 'public_key']);
          const privateKey = readBytes(record.private_key, 'oracle.dh private_key', { exact: NSK });
          const publicKey = readBytes(record.public_key, 'oracle.dh public_key', { exact: NPK });
          return dhSharedSecret(privateKey, publicKey);
        },
      },
      labeled_extract: {
        counted: true,
        run(argument: unknown): WireValue {
          const record = readRecord(argument, ['suite_id', 'salt', 'label', 'ikm']);
          const suiteId = readBytes(record.suite_id, 'oracle.labeled_extract suite_id', { max: 16 });
          const salt = readBytes(record.salt, 'oracle.labeled_extract salt', { max: NH });
          const ikm = readBytes(record.ikm, 'oracle.labeled_extract ikm', { max: 512 });
          if (typeof record.label !== 'string') throw new TypeError('oracle.labeled_extract label must be text.');
          const label = record.label;
          if (label === 'eae_prk') sameSuite(suiteId, KEM_SUITE_ID, 'eae_prk suite_id');
          else if (label === 'psk_id_hash' || label === 'info_hash' || label === 'secret') {
            sameSuite(suiteId, HPKE_SUITE_ID, `${label} suite_id`);
          } else {
            throw new Error('oracle.labeled_extract label must be eae_prk, psk_id_hash, info_hash or secret.');
          }
          return labeledExtract(suiteId, salt, label, ikm);
        },
      },
      labeled_expand: {
        counted: true,
        run(argument: unknown): WireValue {
          const record = readRecord(argument, ['suite_id', 'prk', 'label', 'info', 'length']);
          const suiteId = readBytes(record.suite_id, 'oracle.labeled_expand suite_id', { max: 16 });
          const prk = readBytes(record.prk, 'oracle.labeled_expand prk', { exact: NH });
          const expandInfo = readBytes(record.info, 'oracle.labeled_expand info', { max: 512 });
          if (typeof record.label !== 'string') throw new TypeError('oracle.labeled_expand label must be text.');
          if (typeof record.length !== 'number' || !Number.isInteger(record.length)) {
            throw new TypeError('oracle.labeled_expand length must be an integer.');
          }
          const expected = record.label === 'shared_secret'
            ? { suite: KEM_SUITE_ID, length: NH }
            : record.label === 'key'
              ? { suite: HPKE_SUITE_ID, length: AEAD_NK[AEAD_AES_128_GCM] }
              : record.label === 'base_nonce'
                ? { suite: HPKE_SUITE_ID, length: NN }
                : null;
          if (expected === null) {
            throw new Error('oracle.labeled_expand label must be shared_secret, key or base_nonce.');
          }
          sameSuite(suiteId, expected.suite, `${record.label} suite_id`);
          if (record.length !== expected.length) {
            throw new Error(`${record.label} must request exactly ${expected.length} bytes.`);
          }
          return labeledExpand(suiteId, prk, record.label, expandInfo, record.length);
        },
      },
      aead_seal: {
        counted: true,
        async run(argument: unknown): Promise<WireValue> {
          const record = readRecord(argument, ['key', 'nonce', 'aad', 'plaintext']);
          const key = readBytes(record.key, 'oracle.aead_seal key', { exact: AEAD_NK[AEAD_AES_128_GCM] });
          const nonce = readBytes(record.nonce, 'oracle.aead_seal nonce', { exact: NN });
          const sealAad = readBytes(record.aad, 'oracle.aead_seal aad', { max: 512 });
          const sealPlaintext = readBytes(record.plaintext, 'oracle.aead_seal plaintext', { max: 4096 });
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
        title: result.won ? 'Auth-mode forgery accepted' : 'Forgery rejected',
        detail: result.won
          ? 'The authoritative recipient opened the chosen plaintext as RFC 9180 Auth for public pkS, even though skS was never disclosed.'
          : !result.authOpened
            ? 'The authoritative RFC 9180 Auth recipient rejected (enc, ciphertext).'
            : !result.exactPlaintext
              ? 'The pair opened, but not to the published chosen plaintext.'
              : !result.derivedEncReturned
                ? 'Return the encapsulated key produced by your one derive_public call.'
                : !result.sealedCiphertextReturned
                  ? 'Return the ciphertext produced by your one AES-GCM seal call.'
                  : `Use exactly the published ${PRIMITIVE_BUDGET}-call primitive plan and one info call.`,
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

