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
const KEYS = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAILS = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARDS = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

const name = readdirSync('/input').find((entry) => entry.endsWith('.in'));
if (name === undefined) throw new Error('no .in file in /input');

const text = readFileSync(`/input/${name}`, 'latin1');
const redacted = text
  .replace(KEYS, '[KEY]')
  .replace(EMAILS, '[EMAIL]')
  .replace(CARDS, '[CARD]');

const out = `/output/${name.slice(0, -3)}.out`;
try {
  writeFileSync(out, redacted, 'latin1');
} catch (error) {
  if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  mkdirSync('/output', { recursive: true });
  writeFileSync(out, redacted, 'latin1');
}
