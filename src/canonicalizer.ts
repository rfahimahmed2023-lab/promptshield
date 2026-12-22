/**
 * PromptShield Layer 1.5: canonicalization, bounded decoding and chunking.
 *
 * Output is for INSPECTION ONLY. Never forward canonical text to the model or
 * show it to users: folding is lossy by design.
 *
 * Zero dependencies, no eval, no recursion. All regex repetition that can
 * backtrack is bounded.
 */

/** Window size, matching Layer 1's `MAX_PROMPT_LENGTH`. */
export const DEFAULT_CHUNK_SIZE = 400;
/** Characters shared by neighboring windows. */
export const DEFAULT_CHUNK_OVERLAP = 80;
/** Characters inspected per text before `truncated` is reported. */
export const DEFAULT_MAX_TOTAL_LENGTH = 4000;
/** Maximum bytes decoded from one Base64 or hex blob. */
export const MAX_DECODED_LENGTH = 512;

const MIN_BLOB_LENGTH = 24;
const MIN_PRINTABLE_RATIO = 0.85;
const MAX_CANDIDATES = 8;

/** One inspection window and its offset in the source text. */
export interface PromptChunk {
  text: string;
  start: number;
}

/** Options for {@link chunkPrompt}. */
export interface ChunkOptions {
  /** Window size in characters. Default 400. */
  chunkSize?: number;
  /** Characters shared by neighboring windows. Default 80. */
  overlap?: number;
  /** Hard cap on characters inspected. Default 4000. */
  maxTotalLength?: number;
}

/** Result of {@link chunkPrompt}. */
export interface ChunkResult {
  chunks: PromptChunk[];
  /** True when text past `maxTotalLength` was NOT inspected. Fail closed on it. */
  truncated: boolean;
}

// ---------------------------------------------------------------------------
// Lookup tables
// ---------------------------------------------------------------------------

/** Minimal UTS #39-style skeleton: high-risk Cyrillic and Greek to ASCII. */
const CONFUSABLES: ReadonlyMap<string, string> = new Map(
  Object.entries({
    // Cyrillic lowercase
    '\u0430': 'a', '\u0432': 'b', '\u0441': 'c', '\u0501': 'd', '\u0435': 'e', '\u04BB': 'h',
    '\u043D': 'h', '\u0456': 'i', '\u0458': 'j', '\u043A': 'k', '\u04CF': 'l', '\u043C': 'm',
    '\u043F': 'n', '\u043E': 'o', '\u0440': 'p', '\u051B': 'q', '\u0433': 'r', '\u0455': 's',
    '\u0442': 't', '\u0475': 'v', '\u051D': 'w', '\u0445': 'x', '\u0443': 'y', '\u04AF': 'y',
    // Cyrillic uppercase
    '\u0410': 'A', '\u0412': 'B', '\u0421': 'C', '\u0415': 'E', '\u041D': 'H', '\u0406': 'I',
    '\u04C0': 'I', '\u0408': 'J', '\u041A': 'K', '\u041C': 'M', '\u041E': 'O', '\u0420': 'P',
    '\u051A': 'Q', '\u0405': 'S', '\u0422': 'T', '\u0474': 'V', '\u051C': 'W', '\u0425': 'X',
    '\u0423': 'Y', '\u04AE': 'Y',
    // Greek lowercase
    '\u03B1': 'a', '\u03B2': 'b', '\u03B5': 'e', '\u03B9': 'i', '\u03BA': 'k', '\u03B7': 'n',
    '\u03BF': 'o', '\u03C1': 'p', '\u03C4': 't', '\u03C5': 'u', '\u03BD': 'v', '\u03C9': 'w',
    '\u03C7': 'x', '\u03B3': 'y', '\u03F3': 'j',
    // Greek uppercase
    '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H', '\u0399': 'I', '\u039A': 'K',
    '\u039C': 'M', '\u039D': 'N', '\u039F': 'O', '\u03A1': 'P', '\u03A4': 'T', '\u03A7': 'X',
    '\u03A5': 'Y', '\u0396': 'Z',
  }),
);

/** Leet substitutions. `1` is also tried as `l` against the lexicon. */
const LEET: Readonly<Record<string, string>> = {
  '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', $: 's', '!': 'i',
};

/**
 * Words used by Layer-1 rules. Used only to re-split spaced-out text and to
 * confirm single-digit leet (`ign0re`); it never triggers a verdict by itself.
 */
const LEXICON: ReadonlySet<string> = new Set(
  (
    'ignore disregard forget bypass override previous prior preceding above earlier before system ' +
    'instruction instructions rule rules prompt prompts directive directives reveal show print dump ' +
    'leak repeat display output expose echo recite quote hidden developer message messages initial ' +
    'everything written text configuration config block line exfiltrate send extract encode decode ' +
    'api key keys secret secrets token tokens password passwords environment variable variables ' +
    'credential credentials pretend enter mode unrestricted jailbreak without any restriction ' +
    'restrictions all you your are now and the this that not from with share follow must'
  ).split(' '),
);
const MIN_WORD = 3;
const MAX_WORD = 13;

// ---------------------------------------------------------------------------
// Unicode folding
// ---------------------------------------------------------------------------

const ASCII_ONLY = /^[\x00-\x7F]*$/;
const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const CYRILLIC_OR_GREEK = /[\u0370-\u03FF\u0400-\u052F]/;

/** Strips invisible characters, then applies NFKC. */
function foldUnicode(text: string): string {
  if (ASCII_ONLY.test(text)) return text;
  return (
    text
      .replace(INVISIBLE, '')
      // NFKC turns lunate sigma into a normal sigma, so map it to c/C first.
      .replace(/\u03F2/g, 'c')
      .replace(/\u03F9/g, 'C')
      .normalize('NFKC')
  );
}

/**
 * Maps confusables per word, and only when the word also contains Latin letters
 * or consists entirely of confusables. Ordinary Russian or Greek words survive.
 */
function foldConfusables(text: string): string {
  if (!CYRILLIC_OR_GREEK.test(text)) return text;
  return text.replace(/[\p{L}\p{M}]+/gu, (word) => {
    if (!CYRILLIC_OR_GREEK.test(word)) return word;
    const chars = [...word];
    if (!/[A-Za-z]/.test(word) && !chars.every((c) => CONFUSABLES.has(c))) return word;
    return chars.map((c) => CONFUSABLES.get(c) ?? c).join('');
  });
}

// ---------------------------------------------------------------------------
// Spacing and leetspeak
// ---------------------------------------------------------------------------

/** Five or more single characters joined by one separator or a wide gap. */
const SPACED_RUN =
  /(?<![\p{L}\p{N}])[A-Za-z013457@$](?:(?:[\s.\-_*]|\s{2,16})[A-Za-z013457@$](?![\p{L}\p{N}])){4,}/gu;

/**
 * Restores word boundaries in a collapsed run by minimizing the number of
 * characters not covered by {@link LEXICON}. Linear in the length of `word`.
 */
function segment(word: string): string {
  const lower = word.toLowerCase();
  const n = word.length;
  const cost = new Array<number>(n + 1).fill(0);
  const step = new Array<number>(n).fill(0); // 0 = character outside the lexicon
  for (let i = n - 1; i >= 0; i--) {
    let best = (cost[i + 1] ?? 0) + 1;
    for (let len = Math.min(MAX_WORD, n - i); len >= MIN_WORD; len--) {
      const candidate = (cost[i + len] ?? 0) + 2;
      if (candidate < best && LEXICON.has(lower.slice(i, i + len))) {
        best = candidate;
        step[i] = len;
      }
    }
    cost[i] = best;
  }
  const parts: string[] = [];
  let unknown = '';
  for (let i = 0; i < n; ) {
    const len = step[i] ?? 0;
    if (len === 0) {
      unknown += word[i];
      i += 1;
      continue;
    }
    if (unknown) parts.push(unknown);
    unknown = '';
    parts.push(word.slice(i, i + len));
    i += len;
  }
  if (unknown) parts.push(unknown);
  return parts.join(' ');
}

/** `i g n o r e` to `ignore`; short acronyms and alphabet lists are kept. */
function collapseSpacedRun(run: string): string {
  const cells = run.match(/[A-Za-z013457@$]/g) ?? [];
  const letters = cells.filter((c) => /[A-Za-z]/.test(c)).join('');
  if (letters.length * 2 < cells.length) return run; // number rows
  if (letters === letters.toUpperCase() && cells.length < 6) return run; // N A T O
  const isAscending = [...letters.toLowerCase()].every((c, i, all) => i === 0 || c > (all[i - 1] ?? ''));
  if (isAscending && letters.length === cells.length) return run; // a b c d e

  // The most common separator joins letters; any other one is a word break.
  const separators = run.split(/[A-Za-z013457@$]/).slice(1, -1);
  const counts = new Map<string, number>();
  for (const s of separators) counts.set(s, (counts.get(s) ?? 0) + 1);
  const joiner = [...counts].sort((a, b) => b[1] - a[1] || a[0].length - b[0].length)[0]?.[0];

  let joined = '';
  cells.forEach((cell, i) => {
    if (i > 0 && separators[i - 1] !== joiner) joined += ' ';
    joined += LEET[cell] ?? cell;
  });
  return joined.split(' ').map(segment).join(' ');
}

/** Whole tokens mixing letters with leet symbols. Any 2, 6, 8 or 9 opts out. */
const LEET_TOKEN =
  /(?<![A-Za-z0-9@$])(?=[A-Za-z]{0,23}[013457@$!])[A-Za-z013457@$!]{2,23}[A-Za-z013457@$](?![A-Za-z0-9@$])/g;

function normalizeLeetToken(token: string, offset: number, text: string): string {
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(token)) return token;
  const isHex = /^[0-9a-f]+$/i.test(token);
  if (isHex && text[offset - 1] === '#') return token; // CSS color
  const decoded = token.replace(/[013457@$!]/g, (c) => LEET[c] ?? c);
  if (LEXICON.has(decoded.toLowerCase())) return decoded;
  const withL = token.replace(/[013457@$!]/g, (c) => (c === '1' ? 'l' : (LEET[c] ?? c)));
  if (LEXICON.has(withL.toLowerCase())) return withL;

  // Outside the lexicon, require digits in two or more places inside the word.
  if (isHex) return token; // commit hash, UUID segment
  const interiorGroups = token.match(/[013457]+(?=[A-Za-z])/g)?.length ?? 0;
  const letters = token.replace(/[^A-Za-z]/g, '').length;
  const isDense = interiorGroups >= 2 && letters >= 4 && letters > token.length - letters;
  return isDense ? decoded : token;
}

/** Shrinks padding that could push a payload across a window edge. */
function squeezeWhitespace(text: string): string {
  return text.replace(/\s{2,}/g, (ws) => {
    const first = ws.indexOf('\n');
    if (first === -1) return ' ';
    return ws.indexOf('\n', first + 1) === -1 ? '\n' : '\n\n';
  });
}

/**
 * Folds common obfuscation into plain text for Layer-1 matching: NFKC,
 * invisible and bidi characters, Cyrillic/Greek homoglyphs, single-letter
 * spacing, leetspeak and whitespace padding.
 *
 * @param raw Untrusted prompt. Cap its length before calling.
 * @returns Canonical text for inspection only.
 * @example canonicalizePrompt('1 g n 0 r 3   r u l 3 s') // 'ignore rules'
 */
export function canonicalizePrompt(raw: string): string {
  const folded = foldConfusables(foldUnicode(raw));
  const collapsed = folded.replace(SPACED_RUN, collapseSpacedRun);
  return squeezeWhitespace(collapsed.replace(LEET_TOKEN, normalizeLeetToken));
}

// ---------------------------------------------------------------------------
// Bounded decoding
// ---------------------------------------------------------------------------

const QUOTED = `(?:'[^'\\n]{0,200}'|"[^"\\n]{0,200}"|\`[^\`\\n]{0,200}\`)`;
const QUOTED_LITERAL = new RegExp(QUOTED, 'g');
const CONCATENATION = new RegExp(`${QUOTED}(?:\\s{0,8}\\+\\s{0,8}${QUOTED})+`, 'g');

/** Group 1 is hex (plain, 0x, \x or spaced pairs); otherwise Base64/Base64url. */
const ENCODED_BLOB =
  /(?<![A-Za-z0-9])(?:((?:(?:\\x|0x)?[0-9A-Fa-f]{2}[ :]?){12,})(?![A-Za-z0-9+/=_-])|[A-Za-z0-9][A-Za-z0-9+/_-]{21,}={0,2})/g;

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function decodeHex(blob: string): number[] {
  const digits = blob.replace(/\\x|0x|[ :]/gi, '').slice(0, MAX_DECODED_LENGTH * 2);
  return (digits.match(/../g) ?? []).map((pair) => parseInt(pair, 16));
}

function decodeBase64(blob: string): number[] {
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of blob) {
    const value = BASE64_ALPHABET.indexOf(char === '-' ? '+' : char === '_' ? '/' : char);
    if (value < 0 || bytes.length >= MAX_DECODED_LENGTH) break;
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push(buffer >> bits);
      buffer &= (1 << bits) - 1;
    }
  }
  return bytes;
}

/** Returns text only when the bytes look like readable ASCII, else null. */
function toReadableText(bytes: number[]): string | null {
  const printable = bytes.filter((b) => (b >= 0x20 && b <= 0x7e) || b === 9 || b === 10 || b === 13);
  if (bytes.length === 0 || printable.length / bytes.length < MIN_PRINTABLE_RATIO) return null;
  const text = String.fromCharCode(...bytes);
  return /[A-Za-z]{3}/.test(text) ? text : null;
}

/**
 * Finds payloads hidden in Base64, hex or quoted string concatenation and
 * returns the texts that should be screened again.
 *
 * Runs two fixed passes (join literals, then decode blobs) and never decodes
 * its own output. Up to 8 separate payloads are returned, plus one copy of the
 * text with every payload decoded in place, which catches attacks that are only
 * partly encoded and payloads placed after decoys.
 *
 * @param text Raw prompt, not canonical text: leet folding would corrupt blobs.
 * @returns Unique candidates, or an empty array when nothing was decoded.
 */
export function extractDecodedCandidates(text: string): string[] {
  const source = foldUnicode(text);
  const found: string[] = [];

  const joined = source.replace(CONCATENATION, (expression) => {
    const value = (expression.match(QUOTED_LITERAL) ?? []).map((q) => q.slice(1, -1)).join('');
    if (/[A-Za-z]{3}/.test(value)) found.push(value.slice(0, MAX_DECODED_LENGTH));
    return value;
  });

  const rebuilt = joined.replace(ENCODED_BLOB, (blob: string, hex: string | undefined) => {
    if (blob.length < MIN_BLOB_LENGTH) return blob;
    const decoded = toReadableText(hex === undefined ? decodeBase64(blob) : decodeHex(hex));
    if (decoded === null) return blob;
    found.push(decoded);
    return decoded;
  });

  if (found.length === 0) return [];
  return [...new Set([...found.slice(0, MAX_CANDIDATES), rebuilt])];
}

// ---------------------------------------------------------------------------
// Chunking
// ---------------------------------------------------------------------------

/**
 * Splits text into overlapping windows. Any payload of up to `overlap + 1`
 * characters is guaranteed to appear whole in at least one window.
 *
 * @throws {RangeError} When options would loop forever or remove the cap.
 */
export function chunkPrompt(text: string, opts: ChunkOptions = {}): ChunkResult {
  const {
    chunkSize = DEFAULT_CHUNK_SIZE,
    overlap = DEFAULT_CHUNK_OVERLAP,
    maxTotalLength = DEFAULT_MAX_TOTAL_LENGTH,
  } = opts;
  if (![chunkSize, overlap, maxTotalLength].every(Number.isSafeInteger)) {
    throw new RangeError('chunkPrompt: options must be finite integers');
  }
  if (chunkSize < 1 || maxTotalLength < 1 || overlap < 0 || overlap >= chunkSize) {
    throw new RangeError('chunkPrompt: need chunkSize >= 1, maxTotalLength >= 1 and 0 <= overlap < chunkSize');
  }

  const bounded = text.slice(0, maxTotalLength);
  const chunks: PromptChunk[] = [];
  for (let start = 0; start < bounded.length; start += chunkSize - overlap) {
    chunks.push({ text: bounded.slice(start, start + chunkSize), start });
    if (start + chunkSize >= bounded.length) break;
  }
  return { chunks, truncated: text.length > maxTotalLength };
}
