import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Challenge card also points at one source from inside its own panel: the Further reading
 * entry with this DOI, under the short name the card's link shows. */
const CHALLENGE_SOURCE = '10.17487/RFC9180';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [CHALLENGE_SOURCE]: 'RFC 9180',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function recordFor(key: string): ReadingRecord {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  if (!record) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return record;
}

function paperFromList(key: string): ReadingPaper {
  const record = recordFor(key);
  const short = SHORT_NAMES[key];
  if (!short) throw new Error(`No short name for ${key}.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id to the Further reading entries its panel cites, with the panel's own sentence. */
export const EXHIBIT_NOTES = {
  challenge: [
    {
      paper: CHALLENGE_SOURCE,
      why: 'The Challenge executes RFC 9180 §9.1.1: compromised skR lets an attacker construct a ciphertext accepted as Auth mode for public pkS without learning skS.',
    },
  ],
} as const;

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(
  exhibit: keyof typeof EXHIBIT_NOTES,
  card: Omit<StudentExerciseCard, 'notes' | 'links'>,
): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, exhibit, card);
}
