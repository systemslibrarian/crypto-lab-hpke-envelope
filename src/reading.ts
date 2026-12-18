import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** The exact five sources selected and registry-verified during search batch 4. */
export const READING_DATA = {
  papers: {
    rfc: {
      doi: '10.17487/RFC9180',
      cite: 'Richard Barnes et al., “Hybrid Public Key Encryption,” RFC 9180, February 2022',
      short: 'RFC 9180',
      library: 'CL18597',
      checkedUtc: '2026-12-14',
    },
    psk: {
      doi: '10.1007/978-981-99-8736-8_11',
      cite: 'Joël Alwen et al., “The Pre-Shared Key Modes of HPKE,” PKC 2024, pp. 331–365',
      short: 'Alwen et al. (2024)',
      library: 'CL8849',
      checkedUtc: '2026-12-14',
    },
    formal: {
      doi: '10.1007/978-3-030-77870-5_4',
      cite: 'Joël Alwen et al., “Analysing the HPKE Standard,” EUROCRYPT 2021, pp. 87–116',
      short: 'Alwen et al. (2021)',
      library: 'CL9674',
      checkedUtc: '2026-12-14',
    },
    oneMessage: {
      url: 'https://eprint.iacr.org/2020/243',
      cite: 'Benjamin Lipp, “Analyzing the HPKE Standard,” IACR ePrint 2020/243',
      short: 'Lipp (2020)',
      library: 'CL9655',
      checkedUtc: '2026-12-14',
    },
    joint: {
      doi: '10.1007/3-540-46035-7_6',
      cite: 'Jee Hea An, Yevgeniy Dodis and Tal Rabin, “On the Security of Joint Signature and Encryption,” EUROCRYPT 2002, pp. 83–107',
      short: 'An, Dodis and Rabin (2002)',
      library: 'EP2002-0046',
      checkedUtc: '2026-12-14',
    },
  },
  exhibits: {
    'pipeline-and-modes': [
      { paper: 'rfc', why: 'Defines the implemented DHKEM, labeled key schedule, four RFC 9180 modes, nonce sequence and the §9.1.1 recipient-key KCI boundary.' },
      { paper: 'formal', why: 'Supplies the formal-analysis boundary behind the composition claims without turning this classroom implementation into a production assurance claim.' },
    ],
    'psk-modes': [
      { paper: 'psk', why: 'Separately analyzes the PSK and AuthPSK modes rather than treating their guarantees as an automatic corollary of Base or Auth.' },
    ],
    'compromise-and-export': [
      { paper: 'oneMessage', why: 'Covers one-message security, export and compromise cases used to scope the page’s sender/recipient compromise statements.' },
    ],
    'signcryption-profile': [
      { paper: 'joint', why: 'Provides the generic joint signature-and-encryption model; the page explicitly does not claim its proof transfers automatically to this bounded profile.' },
    ],
    challenge: [
      { paper: 'rfc', why: 'The Challenge executes RFC 9180 §9.1.1: compromised skR lets an attacker construct a ciphertext accepted as Auth mode for public pkS without learning skS.' },
    ],
  },
  labels: {
    'pipeline-and-modes': 'Pipeline, modes and non-goals',
    'psk-modes': 'PSK and AuthPSK boundary',
    'compromise-and-export': 'One-message, export and compromise boundary',
    'signcryption-profile': 'Sign-then-Encrypt comparison',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export const READING_ORDER = [
  'pipeline-and-modes',
  'psk-modes',
  'compromise-and-export',
  'signcryption-profile',
  'challenge',
] as const;

export function withReading(
  exhibit: keyof typeof READING_DATA.exhibits,
  card: Omit<StudentExerciseCard, 'notes' | 'links'>,
): StudentExerciseCard {
  return withReadingNotes(READING_DATA, exhibit, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, { exhibitOrder: READING_ORDER });
}
