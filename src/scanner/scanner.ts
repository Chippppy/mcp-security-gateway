import { strings } from '../util/walk';
import { MAX_DESCRIPTION_STRING, RULES } from './rules';

export interface Finding {
  rule: string;
}

// Zero-width characters, bidirectional controls and Unicode "tag" characters.
const INVISIBLE = /[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
// A zero-width joiner between emoji is normal and not worth reporting.
// eslint-disable-next-line no-misleading-character-class -- variation selector and skin tones are optional
const EMOJI_JOINER = /(?<=\p{Extended_Pictographic}[\ufe0f\u{1f3fb}-\u{1f3ff}]?)\u200d(?=\p{Extended_Pictographic})/gu;
const BASE64_RUN = /[A-Za-z0-9+/_-]{24,}={0,2}/g;

const normalise = (text: string) =>
  text
    .replace(INVISIBLE, '')
    .normalize('NFKC')
    .replace(/[^\S\n]+/g, ' ')
    .toLowerCase();

function matchRules(text: string, found: Set<string>) {
  // Check with line breaks both kept and flattened, so wrapping cannot split a phrase.
  const lines = normalise(text);
  const flat = lines.replace(/\s+/g, ' ');
  for (const rule of RULES) {
    if (rule.pattern.test(lines) || rule.pattern.test(flat)) found.add(rule.id);
  }
}

/** Decodes a base64 run if the result reads as text. */
function decodeText(run: string): string | undefined {
  const decoded = Buffer.from(run, 'base64').toString('utf-8');
  // eslint-disable-next-line no-control-regex -- tab and newlines count as text
  const readable = decoded.length >= 16 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded) && decoded.includes(' ');
  return readable ? decoded : undefined;
}

function scanString(text: string, found: Set<string>, isDescription: boolean) {
  if (text.replace(EMOJI_JOINER, '').match(INVISIBLE)) found.add('invisible-characters');
  matchRules(text, found);
  for (const [run] of text.matchAll(BASE64_RUN)) {
    const decoded = decodeText(run);
    if (decoded === undefined) continue;
    // Readable text hidden in a description has no good reason to be encoded.
    if (isDescription) found.add('encoded-text');
    const inner = new Set<string>();
    matchRules(decoded, inner);
    if (inner.size > 0) found.add('encoded-instructions');
  }
  if (isDescription && text.length > MAX_DESCRIPTION_STRING) found.add('oversized-description');
}

const result = (found: Set<string>): Finding[] => [...found].sort().map(rule => ({ rule }));

/** Scans every string a model could see in a tool definition or server instructions. */
export function scanDefinition(definition: unknown): Finding[] {
  const found = new Set<string>();
  for (const text of strings(definition)) scanString(text, found, true);
  return result(found);
}

/** Binary payloads in MCP content blocks are not prose, so they are not scanned. */
const isBinaryField = (key: string, parent: object) => {
  const type = (parent as { type?: unknown }).type;
  return key === 'blob' || (key === 'data' && (type === 'image' || type === 'audio'));
};

export function scanOutput(output: unknown): Finding[] {
  const found = new Set<string>();
  for (const text of strings(output, isBinaryField)) scanString(text, found, false);
  return result(found);
}

export const describe = (findings: Finding[]) => findings.map(f => f.rule).join(', ');
