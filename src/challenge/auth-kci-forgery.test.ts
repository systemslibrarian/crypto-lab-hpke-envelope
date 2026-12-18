/// <reference types="node" />

import { describe, expect, it } from 'vitest';

import { aeadOpen } from '../hpke/aead.js';
import { hexToBytes } from '../hpke/bytes.js';
import { AEAD_AES_128_GCM, MODE_AUTH } from '../hpke/consts.js';
import { type KeyPair } from '../hpke/dhkem.js';
import { setupSender } from '../hpke/hpke.js';
import fixture from '../../python/fixtures/auth-kci.json';
import {
  DH_CALLS,
  DERIVE_PUBLIC_CALLS,
  EXPAND_CALLS,
  EXTRACT_CALLS,
  INFO_BUDGET,
  PRIMITIVE_BUDGET,
  RANDOM_FORGERY_BASELINE,
  SEAL_CALLS,
  createAuthKciChallenge,
  evaluateAuthKciForgery,
  type AuthForgeryAnswer,
} from './auth-kci-forgery.js';
import type { KitLogEntry, StudentGame, WireValue } from 'crypto-lab-hidden-bit/experiments';

const contractOwner = 'pins one info call, the exact 11-call primitive plan and a tuple of Auth bytes';
const forgeOwner = 'accepts the RFC 9180 recipient-key KCI construction and rejects a random forgery';
const schemaOwner = 'enforces strict primitive records, suite labels, lengths, budgets and result shape';
const evidenceOwner = 'requires Auth open, exact plaintext, returned oracle outputs and the complete plan';
const disclosureOwner = 'discloses recipient skR and public pkS without ever disclosing sender skS';

const recipient: KeyPair = {
  sk: hexToBytes(fixture.recipient_private_key_hex),
  pk: hexToBytes(fixture.recipient_public_key_hex),
};
const sender: KeyPair = {
  sk: hexToBytes(fixture.sender_private_key_hex),
  pk: hexToBytes(fixture.sender_public_key_hex),
};
const fixtureOptions = {
  recipient,
  sender,
  info: hexToBytes(fixture.info_hex),
  aad: hexToBytes(fixture.aad_hex),
  plaintext: hexToBytes(fixture.plaintext_hex),
  forgeIkm: hexToBytes(fixture.forge_ikm_hex),
} as const;

interface Info {
  recipient_private_key: Uint8Array;
  recipient_public_key: Uint8Array;
  sender_public_key: Uint8Array;
  kem_suite_id: Uint8Array;
  hpke_suite_id: Uint8Array;
  mode: number;
  info: Uint8Array;
  aad: Uint8Array;
  plaintext: Uint8Array;
  forge_ikm: Uint8Array;
  sender_private_key_disclosed: boolean;
}

async function solve(game: StudentGame<AuthForgeryAnswer>): Promise<AuthForgeryAnswer> {
  const info = await game.oracles.info(null) as unknown as Info;
  const enc = await game.oracles.derive_public(info.forge_ikm) as Uint8Array;
  const dh1 = await game.oracles.dh({
    private_key: info.recipient_private_key,
    public_key: enc,
  }) as Uint8Array;
  const dh2 = await game.oracles.dh({
    private_key: info.recipient_private_key,
    public_key: info.sender_public_key,
  }) as Uint8Array;
  const eaePrk = await game.oracles.labeled_extract({
    suite_id: info.kem_suite_id,
    salt: new Uint8Array(0),
    label: 'eae_prk',
    ikm: new Uint8Array([...dh1, ...dh2]),
  }) as Uint8Array;
  const sharedSecret = await game.oracles.labeled_expand({
    suite_id: info.kem_suite_id,
    prk: eaePrk,
    label: 'shared_secret',
    info: new Uint8Array([...enc, ...info.recipient_public_key, ...info.sender_public_key]),
    length: 32,
  }) as Uint8Array;
  const pskIdHash = await game.oracles.labeled_extract({
    suite_id: info.hpke_suite_id,
    salt: new Uint8Array(0),
    label: 'psk_id_hash',
    ikm: new Uint8Array(0),
  }) as Uint8Array;
  const infoHash = await game.oracles.labeled_extract({
    suite_id: info.hpke_suite_id,
    salt: new Uint8Array(0),
    label: 'info_hash',
    ikm: info.info,
  }) as Uint8Array;
  const scheduleContext = new Uint8Array([info.mode, ...pskIdHash, ...infoHash]);
  const secret = await game.oracles.labeled_extract({
    suite_id: info.hpke_suite_id,
    salt: sharedSecret,
    label: 'secret',
    ikm: new Uint8Array(0),
  }) as Uint8Array;
  const key = await game.oracles.labeled_expand({
    suite_id: info.hpke_suite_id,
    prk: secret,
    label: 'key',
    info: scheduleContext,
    length: 16,
  }) as Uint8Array;
  const nonce = await game.oracles.labeled_expand({
    suite_id: info.hpke_suite_id,
    prk: secret,
    label: 'base_nonce',
    info: scheduleContext,
    length: 12,
  }) as Uint8Array;
  const ciphertext = await game.oracles.aead_seal({
    key,
    nonce,
    aad: info.aad,
    plaintext: info.plaintext,
  }) as Uint8Array;
  return { enc, ciphertext };
}

function log(method: string, counted: boolean, output: WireValue): KitLogEntry {
  return { method, counted, input: null, output };
}

function completeLog(answer: AuthForgeryAnswer): KitLogEntry[] {
  return [
    log('info', false, {}),
    log('derive_public', true, answer.enc),
    ...Array.from({ length: DH_CALLS }, () => log('dh', true, new Uint8Array(32))),
    ...Array.from({ length: EXTRACT_CALLS }, () => log('labeled_extract', true, new Uint8Array(32))),
    ...Array.from({ length: EXPAND_CALLS }, () => log('labeled_expand', true, new Uint8Array(32))),
    log('aead_seal', true, answer.ciphertext),
  ];
}

describe('HPKE Auth recipient-key KCI Challenge', () => {
  it(contractOwner, () => {
    expect(INFO_BUDGET).toBe(1);
    expect(PRIMITIVE_BUDGET).toBe(11);
    expect(DERIVE_PUBLIC_CALLS).toBe(1);
    expect(DH_CALLS).toBe(2);
    expect(EXTRACT_CALLS).toBe(4);
    expect(EXPAND_CALLS).toBe(3);
    expect(SEAL_CALLS).toBe(1);
    expect(RANDOM_FORGERY_BASELINE).toBe('2^-128');
  });

  it('reproduces the RFC 9180 Appendix A Auth vector through the compromised-recipient path', async () => {
    const game = createAuthKciChallenge(fixtureOptions);
    const answer = await solve(game);
    expect(Buffer.from(answer.enc).toString('hex')).toBe(fixture.enc_hex);
    expect(Buffer.from(answer.ciphertext).toString('hex')).toBe(fixture.ciphertext_hex);
    await expect(game.finish(game.parseResult([answer.enc, answer.ciphertext]))).resolves.toMatchObject({
      won: true,
      record: {
        auth_opened: true,
        exact_plaintext: true,
        returned_derived_enc: true,
        returned_sealed_ciphertext: true,
        exact_primitive_plan: true,
        info_calls: 1,
        counted_calls: 11,
        sender_private_key_disclosed: false,
        random_tag_baseline: '2^-128',
      },
    });
  });

  it(forgeOwner, async () => {
    for (let index = 0; index < 8; index += 1) {
      const game = createAuthKciChallenge();
      const answer = await solve(game);
      await expect(game.finish(game.parseResult([answer.enc, answer.ciphertext]))).resolves.toMatchObject({ won: true });
    }

    const blind = createAuthKciChallenge(fixtureOptions);
    const answer = {
      enc: sender.pk,
      ciphertext: new Uint8Array(hexToBytes(fixture.plaintext_hex).length + 16),
    };
    await expect(blind.finish(blind.parseResult([answer.enc, answer.ciphertext]))).resolves.toMatchObject({ won: false });

    const setup = setupSender({
      mode: MODE_AUTH,
      aeadId: AEAD_AES_128_GCM,
      pkR: recipient.pk,
      skS: sender.sk,
      info: fixtureOptions.info,
      ephemeralIkm: fixtureOptions.forgeIkm,
    });
    const alternateAad = new TextEncoder().encode('student-selected alternate AAD');
    const sealOnly = createAuthKciChallenge(fixtureOptions);
    const ciphertext = await sealOnly.oracles.aead_seal({
      key: setup.schedule.key,
      nonce: setup.schedule.baseNonce,
      aad: alternateAad,
      plaintext: fixtureOptions.plaintext,
    }) as Uint8Array;
    await expect(aeadOpen(
      AEAD_AES_128_GCM,
      setup.schedule.key,
      setup.schedule.baseNonce,
      alternateAad,
      ciphertext,
    )).resolves.toEqual(fixtureOptions.plaintext);
    await expect(aeadOpen(
      AEAD_AES_128_GCM,
      setup.schedule.key,
      setup.schedule.baseNonce,
      fixtureOptions.aad,
      ciphertext,
    )).rejects.toThrow('authentication tag');
  });

  it(disclosureOwner, async () => {
    const game = createAuthKciChallenge(fixtureOptions);
    const info = await game.oracles.info(null) as unknown as Record<string, unknown>;
    expect(info.recipient_private_key).toEqual(recipient.sk);
    expect(info.sender_public_key).toEqual(sender.pk);
    expect(info.sender_private_key).toBeUndefined();
    expect(info.sender_private_key_disclosed).toBe(false);
  });

  it(schemaOwner, async () => {
    await expect(createAuthKciChallenge(fixtureOptions).oracles.info('extra')).rejects.toThrow('no argument');
    const repeatedInfo = createAuthKciChallenge(fixtureOptions);
    await repeatedInfo.oracles.info(null);
    await expect(repeatedInfo.oracles.info(null)).rejects.toThrow('at most 1');

    await expect(createAuthKciChallenge(fixtureOptions).oracles.derive_public(new Uint8Array(31))).rejects.toThrow('32 bytes');
    await expect(createAuthKciChallenge(fixtureOptions).oracles.dh({ private_key: recipient.sk })).rejects.toThrow('exactly');
    await expect(createAuthKciChallenge(fixtureOptions).oracles.labeled_extract({
      suite_id: new Uint8Array(5), salt: new Uint8Array(0), label: 'wrong', ikm: new Uint8Array(0),
    })).rejects.toThrow('label');
    await expect(createAuthKciChallenge(fixtureOptions).oracles.labeled_extract({
      suite_id: new Uint8Array(10), salt: new Uint8Array(0), label: 'info_hash', ikm: new Uint8Array(0),
    })).rejects.toThrow('suite');
    await expect(createAuthKciChallenge(fixtureOptions).oracles.labeled_expand({
      suite_id: new Uint8Array(10), prk: new Uint8Array(32), label: 'key', info: new Uint8Array(0), length: 32,
    })).rejects.toThrow(/suite|exactly/);

    const game = createAuthKciChallenge(fixtureOptions);
    expect(() => game.parseResult('not a tuple')).toThrow('tuple');
    expect(() => game.parseResult([new Uint8Array(31), new Uint8Array(1)])).toThrow('32 bytes');
    expect(() => game.parseResult([
      new Uint8Array(32), new Uint8Array(hexToBytes(fixture.plaintext_hex).length + 15),
    ])).toThrow('exactly');
  });

  it(evidenceOwner, async () => {
    const answer = {
      enc: hexToBytes(fixture.enc_hex),
      ciphertext: hexToBytes(fixture.ciphertext_hex),
    };
    const evaluate = (candidate: AuthForgeryAnswer, entries = completeLog(answer)) => evaluateAuthKciForgery(
      candidate,
      recipient,
      sender.pk,
      fixtureOptions.info,
      fixtureOptions.aad,
      fixtureOptions.plaintext,
      entries,
    );
    await expect(evaluate(answer)).resolves.toMatchObject({
      authOpened: true,
      exactPlaintext: true,
      derivedEncReturned: true,
      sealedCiphertextReturned: true,
      exactPrimitivePlan: true,
      won: true,
    });

    const alternateSender = setupSender({
      mode: MODE_AUTH,
      aeadId: AEAD_AES_128_GCM,
      pkR: recipient.pk,
      skS: sender.sk,
      info: fixtureOptions.info,
      ephemeralIkm: fixtureOptions.forgeIkm,
    });
    const alternatePlaintext = new TextEncoder().encode('a different chosen plaintext');
    const alternateSealed = await alternateSender.context.seal(fixtureOptions.aad, alternatePlaintext);
    const alternate = { enc: alternateSender.enc, ciphertext: alternateSealed.ct };
    await expect(evaluate(alternate, completeLog(alternate))).resolves.toMatchObject({
      authOpened: true,
      exactPlaintext: false,
      derivedEncReturned: true,
      sealedCiphertextReturned: true,
      exactPrimitivePlan: true,
      won: false,
    });

    const changedCiphertext = answer.ciphertext.slice();
    changedCiphertext[0] ^= 1;
    await expect(evaluate({ ...answer, ciphertext: changedCiphertext })).resolves.toMatchObject({
      authOpened: false,
      won: false,
    });

    const wrongEncLog = completeLog(answer);
    wrongEncLog[1] = log('derive_public', true, sender.pk);
    await expect(evaluate(answer, wrongEncLog)).resolves.toMatchObject({
      authOpened: true,
      derivedEncReturned: false,
      won: false,
    });

    const wrongSealLog = completeLog(answer);
    wrongSealLog[wrongSealLog.length - 1] = log('aead_seal', true, new Uint8Array(answer.ciphertext.length));
    await expect(evaluate(answer, wrongSealLog)).resolves.toMatchObject({
      authOpened: true,
      sealedCiphertextReturned: false,
      won: false,
    });

    for (const method of ['info', 'derive_public', 'dh', 'labeled_extract', 'labeled_expand', 'aead_seal']) {
      const entries = completeLog(answer);
      entries.splice(entries.findIndex((entry) => entry.method === method), 1);
      await expect(evaluate(answer, entries)).resolves.toMatchObject({
        authOpened: true,
        exactPrimitivePlan: false,
        won: false,
      });
    }

    const uncounted = completeLog(answer);
    uncounted[1] = { ...uncounted[1]!, counted: false };
    await expect(evaluate(answer, uncounted)).resolves.toMatchObject({
      authOpened: true,
      exactPrimitivePlan: false,
      won: false,
    });
  });
});
