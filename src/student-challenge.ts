import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/forge.py?raw';
import solution from '../python/solutions/auth_kci.py?raw';
import {
  PRIMITIVE_BUDGET,
  RANDOM_FORGERY_BASELINE,
  createAuthKciChallenge,
  type AuthForgeryAnswer,
} from './challenge/auth-kci-forgery.js';
import { withReading } from './reading.js';

export const PYTHON_STARTER = starter;
export const PYTHON_AUTH_KCI = solution;

const exercise: StudentExercise<AuthForgeryAnswer> = {
  id: 'hpke-auth-kci-forgery',
  label: 'Forge an Auth-mode envelope after recipient compromise',
  description:
    'Use compromised skR and public pkS to construct a fresh RFC 9180 Auth ciphertext that the recipient accepts as the sender.',
  inputHint:
    'Return exactly the tuple (enc, ciphertext). enc is 32 bytes; ciphertext is the chosen plaintext plus the 16-byte AES-GCM tag.',
  apiHint:
    `def forge(oracle) calls info() once, then uses the exact ${PRIMITIVE_BUDGET}-call plan: derive_public ×1, dh ×2, labeled_extract ×4, labeled_expand ×3 and aead_seal ×1.`,
  metric: {
    kind: 'ciphertext-forgery',
    explanation:
      `Forgery success is the fraction of fresh sender/recipient contexts for which the authoritative RFC 9180 Auth recipient opens the exact chosen plaintext under public pkS, even though skS was never disclosed. A random ciphertext has only the AES-GCM tag baseline ${RANDOM_FORGERY_BASELINE}.`,
  },
  card: withReading('challenge', {
    construction:
      'RFC 9180 Auth with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM. Each trial generates fresh sender/recipient keys, context bytes, AAD, chosen plaintext and attacker KEM input.',
    game:
      'The recipient private key is compromised; the claimed sender private key is not. Construct (enc, ciphertext) that the authoritative Auth recipient accepts as public pkS and that opens to the published chosen plaintext.',
    budget:
      `One free info call and exactly ${PRIMITIVE_BUDGET} bounded primitive calls. Return a 32-byte enc and one AES-GCM ciphertext; malformed records, labels, suite identifiers, lengths, extra calls or unawaited calls fail closed.`,
    predict:
      `The §9.1.1 KCI construction should forge every eligible trial. A random ciphertext should succeed with probability only ${RANDOM_FORGERY_BASELINE}.`,
  }),
  starter: 'async function forge(oracle) { const info = await oracle.info(); return [info.sender_public_key, new Uint8Array(info.plaintext.length + 16)]; }',
  python: {
    starter,
    apiHint:
      'def forge(oracle) -> tuple[bytes, bytes] returns (enc, ciphertext). Oracle record arguments use the field names shown in the starter card and transcript.',
  },
  worked: {
    source: 'async function forge(oracle) { /* AuthDecap with compromised skR, then the Auth key schedule and AES-GCM seal */ }',
    pythonSource: solution,
    title: 'Run the recipient side forward as the attacker',
    prediction: 'Exact Auth-mode forgery on every eligible fresh trial.',
    explanation:
      'AuthDecap computes both DH shares with skR: DH(skR, enc) and DH(skR, pkS). Once skR is compromised, public pkS is enough to reproduce the same KEM secret and Auth key schedule the recipient will use. The checker independently runs SetupAuthR/Open and never exposes or substitutes skS.',
  },
  createGame: () => createAuthKciChallenge(),
};

export function mountHpkeEnvelopeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Forge a fresh RFC 9180 Auth envelope after the recipient key is compromised.',
    intro:
      'The sender-evidence exhibit runs this KCI attack for you. Here your own Python program reconstructs the recipient’s Auth context from compromised skR and public pkS, then creates the ciphertext that passes the real verifier.',
    rules:
      `Every trial samples fresh sender and recipient keys, info, AAD, chosen plaintext and attacker KEM input. Call info() exactly once and follow the exact ${PRIMITIVE_BUDGET}-call primitive plan. Return exactly (enc, ciphertext). The checker invokes this lab’s independent SetupAuthR/Open path, requires the exact chosen plaintext, requires the returned enc and ciphertext to be the outputs of your bounded calls, and confirms that skS was never disclosed. Exceptions, timeouts, malformed values and extra calls fail closed.`,
    runtimeHint:
      'Every trial receives a fresh Python namespace and fresh cryptographic state. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript shows the compromised recipient key, public suite/context inputs and bounded primitive outputs. It never reveals the claimed sender private key.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Derive a fresh public enc from the published attacker IKM.',
        'Compute DH(skR, enc) and DH(skR, pkS), then the Auth KEM extract-and-expand.',
        'Build the Auth key-schedule context and derive the AES key and base nonce.',
        'Seal the chosen plaintext and explain why the recipient accepts without any use of skS.',
      ],
      handIn:
        'Submit your Python program, completed run identifier and success interval, plus one sentence separating recipient authentication in Auth mode from transferable signature evidence.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'hpke-envelope-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'hpke-envelope-auth-kci.json',
  });
}
