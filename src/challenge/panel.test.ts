import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { PYTHON_AUTH_KCI, PYTHON_STARTER, exercise } from '../student-challenge';
import { DERIVE_PUBLIC_CALLS, DH_CALLS, EXPAND_CALLS, EXTRACT_CALLS, PRIMITIVE_BUDGET, SEAL_CALLS } from './auth-kci-forgery';

const read = (path: string): string => readFileSync(resolve(path), 'utf8');
const times = (count: number): string => ['never', 'once', 'twice', 'three times', 'four times'][count]!;

describe('Challenge panel text', () => {
  it('shows the kit starter and worked solution, and keeps the lines that the browser spec edits', () => {
    expect(PYTHON_STARTER).toBe(read('python/starters/forge.py'));
    expect(PYTHON_AUTH_KCI).toBe(read('python/solutions/auth_kci.py'));
    for (const line of ['return enc, ciphertext', '"public_key": info["sender_public_key"],']) {
      expect(PYTHON_AUTH_KCI.split(line)).toHaveLength(2);
    }
  });

  it('states the call plan that the game uses', () => {
    const plan = `derive_public ${times(DERIVE_PUBLIC_CALLS)}, dh ${times(DH_CALLS)}, labeled_extract ${times(EXTRACT_CALLS)}, labeled_expand ${times(EXPAND_CALLS)} and aead_seal ${times(SEAL_CALLS)}`;
    expect(exercise.card?.budget).toContain(`exactly ${PRIMITIVE_BUDGET} counted calls: ${plan}.`);
    expect(exercise.python?.apiHint?.replace(/\([^)]*\)/g, '')).toContain(plan);
  });

  it('asks for a prediction instead of giving the answer', () => {
    expect(exercise.card?.predict.endsWith('?')).toBe(true);
    expect(exercise.card?.predict).not.toMatch(/skR|every game|always/);
  });
});
