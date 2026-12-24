import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { PRIMITIVE_BUDGET, INFO_BUDGET } from './auth-kci-forgery.js';

const read = (path: string): string => readFileSync(resolve(path), 'utf8');

// The kit's own tests need the cryptography package, so scripts/test-python.sh runs them
// in a virtual environment (npm run test:python, a part of npm test).
describe('take-home Python kit', () => {
  it('ships the helpers that the page loads', () => {
    expect(read('python/labkit/helpers.py')).toBe(read('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py'));
  });

  it('keeps the page budgets and time limit', () => {
    expect(read('python/oracle.py')).toContain(`INFO_BUDGET = ${INFO_BUDGET}\nPRIMITIVE_BUDGET = ${PRIMITIVE_BUDGET}\n`);
    expect(read('node_modules/crypto-lab-hidden-bit/src/student/python/runtime.ts')).toContain('DEFAULT_TIMEOUT_MS = 4_000;');
    expect(read('python/run_game.py')).toContain('TIME_LIMIT = 4.0 ');
  });

  it('has a starter that names every method and argument but not the attack', () => {
    const starter = read('python/starters/forge.py');
    for (const word of ['derive_public', 'private_key', 'public_key', 'suite_id', 'salt', 'label', 'ikm', 'prk', 'length', 'key', 'nonce', 'aad', 'plaintext']) {
      expect(starter).toContain(word);
    }
    expect(starter).toContain('# TODO');
    expect(starter).not.toContain('recipient_private_key');
    expect(starter).not.toContain('sender_public_key');
  });
});
