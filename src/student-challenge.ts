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

const API_HINT =
  'oracle.info() gives the leaked key and all public values. Each other method does one HPKE step and returns bytes: derive_public(ikm) once, dh({...}) twice, labeled_extract({...}) four times, labeled_expand({...}) three times and aead_seal({...}) once. The starter lists the dict keys and labels that each one takes.';

/** The shared quick reference lists the return shapes of every lab. This game takes only one of them. */
export const RETURN_SHAPE =
  'In this lab, <code>forge(oracle)</code> returns a tuple: <code>return enc, ciphertext</code>. An oracle method takes one argument: bytes for <code>derive_public</code>, one dict for the others, for example <code>oracle.dh({"private_key": a, "public_key": b})</code>.';

export const exercise: StudentExercise<AuthForgeryAnswer> = {
  id: 'hpke-auth-kci-forgery',
  label: 'Forge an Auth-mode message with the recipient’s stolen key',
  description:
    'The recipient’s private key skR has leaked. The sender’s private key skS has not. Make an HPKE Auth-mode pair (enc, ciphertext) that the recipient accepts as a message from the sender.',
  inputHint:
    'Return the tuple (enc, ciphertext). enc is 32 bytes. ciphertext is the encrypted plaintext followed by the 16-byte AES-GCM tag.',
  apiHint: API_HINT,
  metric: {
    kind: 'ciphertext-forgery',
    explanation:
      `Success rate: the share of fresh games in which the recipient opens your ciphertext in Auth mode, with pkS as the sender, and gets the chosen plaintext. A program that seals with a guessed key passes the 16-byte tag check with probability about ${RANDOM_FORGERY_BASELINE}, so in practice never.`,
  },
  card: withReading('challenge', {
    construction:
      'HPKE (RFC 9180) in Auth mode, run by this lab’s own code: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM. Every game makes a new key pair for the sender and for the recipient, and a new info, aad and plaintext.',
    game:
      'You get the recipient’s private key skR, the public keys pkR and pkS, info, aad, the plaintext to send, and forge_ikm, 32 random bytes for your one-time key. You do not get the sender’s private key skS. Your pair (enc, ciphertext) goes to the recipient, who opens it in Auth mode with pkS as the sender.',
    budget:
      `One call to oracle.info() and exactly ${PRIMITIVE_BUDGET} counted calls: derive_public once, dh twice, labeled_extract four times, labeled_expand three times and aead_seal once. A counted call number ${PRIMITIVE_BUDGET + 1}, a second info() or a wrong argument ends the game as an error. A game with fewer calls is lost.`,
    predict:
      'In Auth mode the sender mixes in DH(skS, pkR), to show the recipient who sent the message. Who else can compute this value? So, how many of 10 games should your forgery win?',
  }),
  starter: 'async function forge(oracle) { const info = await oracle.info(); return [info.sender_public_key, new Uint8Array(info.plaintext.length + 16)]; }',
  python: {
    starter,
    apiHint: API_HINT,
  },
  worked: {
    source: 'async function forge(oracle) { /* AuthDecap with compromised skR, then the Auth key schedule and AES-GCM seal */ }',
    pythonSource: solution,
    title: 'Compute what the recipient computes',
    prediction: 'Wins every game.',
    explanation:
      'The sender uses DH(skE, pkR) and DH(skS, pkR), where skE is the private part of enc. The recipient gets the same two values as DH(skR, enc) and DH(skR, pkS). These need only skR and public keys, so whoever has skR can compute them, run the same KEM step and the same key schedule, and seal any message under the sender’s name. No cipher is broken, and skS is never needed. RFC 9180 §9.1.1 calls this key-compromise impersonation. The attack works only against this recipient, whose key leaked. A signature by the sender stops it, as the Sign-then-Encrypt cases in Exhibit 5 show: making a signature needs the sender’s own signing key.',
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
    goal: 'Use the recipient’s stolen private key to forge a message that this recipient accepts as coming from the sender.',
    intro:
      'HPKE’s Auth mode lets the recipient check who sent a message. Exhibit 5 runs an attack on it for you. Here your own Python program is the attacker: it has the recipient’s private key skR and seals a message in the name of a sender whose private key it never sees.',
    rules:
      `Every game has new keys and a new message. Call oracle.info() once and make exactly the ${PRIMITIVE_BUDGET} calls listed below. Return the enc that your derive_public call gave you and the ciphertext that your aead_seal call gave you. You win if this lab’s own RFC 9180 recipient opens the pair in Auth mode, with pkS as the sender, and gets the chosen plaintext. A wrong argument, a call too many, an error or a game longer than 4 seconds stops the batch, and it never counts as a win.`,
    runtimeHint:
      'Every game runs your program again from the start, with new keys. Python runs in a separate worker on this page; a game that takes longer than 4 seconds is stopped, and the next Run starts clean.',
    traceHint:
      'Your calls in the last game and what each one returned, including the leaked key skR. The sender’s private key skS is not shown.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'In Exhibit 1, choose mode Auth and open the KEM stage. Write down the two DH values that the sender uses.',
        'For each of the two, find which private key and which public key give the recipient the same value.',
        'Run the starter once and read what it prints. Then write the KEM step, the key schedule and the seal, and run 10 games.',
        'Explain why the recipient accepts your message although you never had skS.',
      ],
      handIn:
        'Hand in your program, the file that Export experiment JSON saves, and one sentence: why does Auth mode convince only the recipient, while a signature can also convince other people?',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'hpke-envelope-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'hpke-envelope-auth-kci.json',
    onMount: (mounted) => {
      // The starter prints what arrived. The printed-text box and its section share one name, which
      // axe reports as two landmarks with the same name; the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text of the last game');
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if (item.textContent?.startsWith('Return shapes:')) item.innerHTML = RETURN_SHAPE;
      }
    },
  });
}
