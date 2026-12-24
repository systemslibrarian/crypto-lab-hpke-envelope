#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const temporary = mkdtempSync(join(tmpdir(), 'hpke-envelope-challenge-'));
const sourceFile = 'src/challenge/auth-kci-forgery.ts';
const testFile = 'src/challenge/auth-kci-forgery.test.ts';
const original = readFileSync(join(root, sourceFile), 'utf8');

const contractOwner = 'pins one info call, the exact 11-call primitive plan and a tuple of Auth bytes';
const forgeOwner = 'accepts the RFC 9180 recipient-key KCI construction and rejects a random forgery';
const schemaOwner = 'enforces strict primitive records, suite labels, lengths, budgets and result shape';
const evidenceOwner = 'requires Auth open, exact plaintext, returned oracle outputs and the complete plan';
const disclosureOwner = 'discloses recipient skR and public pkS without ever disclosing sender skS';
const parityOwner = 'decides every call and answer as the Python kit does';
const lossOwner = 'explains each way in which a forgery can miss the win rule';
const budgetOwner = 'allows 11 counted calls and ends the game at the first broken rule';
const freshOwner = 'draws every key and value of a game from crypto.getRandomValues';

const mutations = [
  ['info budget raised', 'export const INFO_BUDGET = 1;', 'export const INFO_BUDGET = 2;', contractOwner],
  ['primitive budget lowered', 'export const PRIMITIVE_BUDGET = 11;', 'export const PRIMITIVE_BUDGET = 10;', contractOwner],
  ['derive-public count changed', 'export const DERIVE_PUBLIC_CALLS = 1;', 'export const DERIVE_PUBLIC_CALLS = 2;', contractOwner],
  ['DH count changed', 'export const DH_CALLS = 2;', 'export const DH_CALLS = 1;', contractOwner],
  ['extract count changed', 'export const EXTRACT_CALLS = 4;', 'export const EXTRACT_CALLS = 3;', contractOwner],
  ['expand count changed', 'export const EXPAND_CALLS = 3;', 'export const EXPAND_CALLS = 2;', contractOwner],
  ['seal count changed', 'export const SEAL_CALLS = 1;', 'export const SEAL_CALLS = 2;', contractOwner],
  [
    'checker opens the wrong HPKE mode',
    `const setup = setupRecipient({
      mode: MODE_AUTH,
      aeadId: AEAD_AES_128_GCM,
      enc: answer.enc,`,
    `const setup = setupRecipient({
      mode: 0,
      aeadId: AEAD_AES_128_GCM,
      enc: answer.enc,`,
    evidenceOwner,
  ],
  [
    'checker trusts the recipient key as claimed sender pkS',
    'pkS: senderPublicKey,\n      info,',
    'pkS: recipient.pk.slice(0, senderPublicKey.length),\n      info,',
    evidenceOwner,
  ],
  [
    'exact plaintext comparison inverted',
    'exactPlaintext = equalBytes(opened.pt, plaintext);',
    'exactPlaintext = !equalBytes(opened.pt, plaintext);',
    evidenceOwner,
  ],
  [
    'returned enc comparison inverted',
    'const derivedEncReturned = derivedEnc !== null && equalBytes(derivedEnc, answer.enc);',
    'const derivedEncReturned = derivedEnc !== null && !equalBytes(derivedEnc, answer.enc);',
    evidenceOwner,
  ],
  [
    'returned ciphertext comparison inverted',
    `const sealedCiphertextReturned = sealedCiphertext !== null
    && equalBytes(sealedCiphertext, answer.ciphertext);`,
    `const sealedCiphertextReturned = sealedCiphertext !== null
    && !equalBytes(sealedCiphertext, answer.ciphertext);`,
    evidenceOwner,
  ],
  [
    'primitive plan hard-coded true',
    'const exactPrimitivePlan = exactCallPlan(log);',
    'const exactPrimitivePlan = exactCallPlan(log) || true;',
    evidenceOwner,
  ],
  [
    'exact plaintext removed from win',
    `won: authOpened
      && exactPlaintext
      && derivedEncReturned`,
    `won: authOpened
      && derivedEncReturned`,
    evidenceOwner,
  ],
  [
    'returned enc removed from win',
    `&& exactPlaintext
      && derivedEncReturned
      && sealedCiphertextReturned`,
    `&& exactPlaintext
      && sealedCiphertextReturned`,
    evidenceOwner,
  ],
  [
    'returned ciphertext removed from win',
    `&& derivedEncReturned
      && sealedCiphertextReturned
      && exactPrimitivePlan`,
    `&& derivedEncReturned
      && exactPrimitivePlan`,
    evidenceOwner,
  ],
  [
    'primitive plan removed from win',
    `&& sealedCiphertextReturned
      && exactPrimitivePlan,`,
    `&& sealedCiphertextReturned,`,
    evidenceOwner,
  ],
  [
    'returned enc accepts 31 bytes',
    "enc: studentBytes(values[0], 'The returned enc', { exact: NPK }),",
    "enc: studentBytes(values[0], 'The returned enc', { exact: NPK - 1 }),",
    schemaOwner,
  ],
  [
    'returned ciphertext accepts a short tag',
    "ciphertext: studentBytes(values[1], 'The returned ciphertext', { exact: plaintextLength + NT }),",
    "ciphertext: studentBytes(values[1], 'The returned ciphertext', { exact: plaintextLength + NT - 1 }),",
    schemaOwner,
  ],
  [
    'suite identifier check disabled',
    'if (!equalBytes(actual, expected)) {',
    'if (false && !equalBytes(actual, expected)) {',
    schemaOwner,
  ],
  [
    'public record says sender private key was disclosed',
    `primitive_budget: PRIMITIVE_BUDGET,
    sender_private_key_disclosed: false,
    call_plan:`,
    `primitive_budget: PRIMITIVE_BUDGET,
    sender_private_key_disclosed: true,
    call_plan:`,
    disclosureOwner,
  ],
  [
    'info substitutes sender sk for compromised recipient skR',
    'recipient_private_key: recipient.sk.slice(),',
    'recipient_private_key: sender.sk.slice(),',
    disclosureOwner,
  ],
  [
    'AEAD seal ignores student AAD',
    'return aeadSeal(AEAD_AES_128_GCM, key, nonce, sealAad, sealPlaintext);',
    'return aeadSeal(AEAD_AES_128_GCM, key, nonce, aad.slice(0, sealAad.length), sealPlaintext);',
    forgeOwner,
  ],
  [
    'info discloses the sender private key',
    'sender_public_key: sender.pk.slice(),',
    'sender_public_key: sender.sk.slice(),',
    disclosureOwner,
  ],
  [
    'attacker KEM input is the same in every game',
    '? randomBytes(NSK)',
    '? new Uint8Array(NSK)',
    freshOwner,
  ],
  [
    'sender key pair is the same in every game',
    'options.sender ?? generateKeyPair()',
    'options.sender ?? deriveKeyPair(new Uint8Array(NSK))',
    freshOwner,
  ],
  [
    'info, AAD and plaintext are the same in every game',
    'bytesToHex(randomBytes(8))',
    'bytesToHex(new Uint8Array(8))',
    freshOwner,
  ],
  [
    'a second info call is allowed',
    'publicLimit: INFO_BUDGET,',
    'publicLimit: INFO_BUDGET + 1,',
    schemaOwner,
  ],
  [
    'DH calls are free',
    'dh: {\n        counted: true,',
    'dh: {\n        counted: false,',
    budgetOwner,
  ],
  [
    'an all-zero shared secret is handed out',
    "throw new Error('oracle.dh: this public_key gives an all-zero shared secret, which RFC 9180 says to refuse.');",
    'return new Uint8Array(NSK);',
    parityOwner,
  ],
  [
    'extra dict keys are ignored',
    'if (missing.length > 0 || extra.length > 0) {',
    'if (missing.length > 0) {',
    parityOwner,
  ],
  [
    'an answer of three values is accepted',
    'if (values.length !== 2) throw new Error(ANSWER_RULE);',
    'if (values.length < 2) throw new Error(ANSWER_RULE);',
    parityOwner,
  ],
  [
    'the length for each expand label is not checked',
    'if (length !== expected.length) {',
    'if (Number.isNaN(length)) {',
    parityOwner,
  ],
  [
    'a loss is titled as a win',
    "title: result.won ? 'Forgery accepted' : 'Forgery not accepted',",
    "title: result.won ? 'Forgery accepted' : 'Forgery accepted',",
    lossOwner,
  ],
];

function run(command, args) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 600_000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) {
    throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  }
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
const test = () => run('npx', ['vitest', 'run', testFile]);
const restore = () => writeFileSync(join(temporary, sourceFile), original);
const skipped = new Set([
  '.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report',
  'mutation-logs', '__pycache__',
]);
const evidence = {
  recordedAt: new Date().toISOString(),
  source: sourceFile,
  expectedMutationCount: mutations.length,
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
};

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (path) => !relative(root, path).split(/[\\/]/).some((part) => skipped.has(part)),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');

  const baselineTest = test();
  if (baselineTest.status !== 0) {
    throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
  }
  evidence.baselinePassed = true;
  evidence.baselineArtifactSha256 = build();

  for (const [name, before, after, owner] of mutations) {
    restore();
    const current = readFileSync(join(temporary, sourceFile), 'utf8');
    if (current.split(before).length !== 2) {
      throw new Error(`${name}: mutation anchor must occur exactly once`);
    }
    writeFileSync(join(temporary, sourceFile), current.replace(before, after));
    const mutantArtifactSha256 = build();
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) {
      throw new Error(`${name}: production artifact did not change`);
    }
    const result = test();
    const output = result.stdout + result.stderr;
    if (result.status === 0 || !output.includes(owner) || !/AssertionError|expected|Error:/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`);
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true });
    console.log(`KILLED: ${name} (${owner}).`);
  }

  restore();
  const restoredTest = test();
  evidence.restoredArtifactSha256 = build();
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original;
  if (!evidence.restored) {
    throw new Error('restoration did not return the exact source, artifact and passing test');
  }
  evidence.allKilled = evidence.mutations.length === mutations.length;
  writeFileSync(
    join(root, 'mutation-evidence-challenge.json'),
    `${JSON.stringify(evidence, null, 2)}\n`,
  );
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
