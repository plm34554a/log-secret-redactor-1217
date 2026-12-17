import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Fastest Log Secret Redactor: mask API keys, emails and card numbers, in
// that exact order, leaving every other byte untouched.
//
// The three patterns name only ASCII characters and a match never contains a
// non-ASCII character, so the log is handled as a latin1 string: each byte
// maps to the code point of the same value, bytes >= 0x80 stay non-word
// characters for \b exactly as decoded non-ASCII text does, and writing the
// result back as latin1 reproduces every untouched byte (CR LF included)
// without a UTF-8 decode/encode round trip.
// Equivalent spellings of the brief's key and card patterns: [-\w] is
// [A-Za-z0-9_-], and a card's three optional gaps are unrolled (a gap
// character is never a digit, so taking it or not is never ambiguous).
const KEYS = /(?:[sp]k|mfk)_[-\w]{12,}/g;
const CARDS = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;

// The email pattern is the expensive one as a regex: its local part matches
// almost any word character, so the engine retries it at nearly every
// position of every long token and backtracks when no "@" follows. Instead
// scan for "@" directly. A match using a given "@" must start at the
// beginning of the maximal run of local-part characters before it (bounded
// by where the previous match ended, as replace resumes there), and its
// domain is the maximal run of domain characters after it, ending at the
// rightmost dot in that run that is followed by at least two letters —
// exactly where the greedy domain part backtracks to — plus the letters
// after that dot. Trying each "@" left to right therefore finds the same
// leftmost, non-overlapping matches as
// /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g.
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const digit = c >= 48 && c <= 57;
  if (letter) LETTER[c] = 1;
  // local: letters, digits and . _ % + -
  if (letter || digit || c === 46 || c === 95 || c === 37 || c === 43 || c === 45) LOCAL[c] = 1;
  // domain: letters, digits and . -
  if (letter || digit || c === 46 || c === 45) DOMAIN[c] = 1;
}

function maskEmails(s: string): string {
  let pos = 0; // where the search resumes (end of the last match)
  let copied = 0; // s[..copied] is already in parts
  let parts: string[] | null = null;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > pos && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) {
      pos = at + 1;
      continue;
    }
    let domainEnd = at + 1;
    while (domainEnd < s.length && DOMAIN[s.charCodeAt(domainEnd)]) domainEnd++;
    let end = -1;
    // At least one domain character must precede the final dot.
    for (let dot = domainEnd - 1; dot >= at + 2; dot--) {
      if (s.charCodeAt(dot) !== 46) continue;
      if (dot + 2 < domainEnd && LETTER[s.charCodeAt(dot + 1)] && LETTER[s.charCodeAt(dot + 2)]) {
        end = dot + 3;
        while (end < domainEnd && LETTER[s.charCodeAt(end)]) end++;
        break;
      }
    }
    if (end < 0) {
      pos = at + 1;
      continue;
    }
    if (parts === null) parts = [];
    parts.push(s.slice(copied, start), '[EMAIL]');
    copied = end;
    pos = end;
  }
  if (parts === null) return s;
  parts.push(s.slice(copied));
  return parts.join('');
}

const name = readdirSync('/input').find((entry) => entry.endsWith('.in'));
if (name === undefined) throw new Error('no .in file in /input');

const text = readFileSync(`/input/${name}`, 'latin1');
const redacted = maskEmails(text.replace(KEYS, '[KEY]')).replace(CARDS, '[CARD]');

const out = `/output/${name.slice(0, -3)}.out`;
try {
  writeFileSync(out, redacted, 'latin1');
} catch (error) {
  if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  mkdirSync('/output', { recursive: true });
  writeFileSync(out, redacted, 'latin1');
}
