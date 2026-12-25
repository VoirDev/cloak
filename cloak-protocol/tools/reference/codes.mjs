// Human-readable codes (PROTOCOL.md §10).

import { sha256 } from './bytes.mjs';

export const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export function crockford(bytes) {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += CROCKFORD[(buffer << (5 - bits)) & 31];
  return out;
}

export const groups = (s, size) => s.match(new RegExp(`.{1,${size}}`, 'g')).join('-');

export const secretKeyCode = (secretKey) =>
  `CS1-${groups(crockford(Buffer.concat([secretKey, sha256(secretKey).subarray(0, 1)])), 4)}`;

export const recoveryKeyCode = (recoveryKey) =>
  `CR1-${groups(crockford(Buffer.concat([recoveryKey, sha256(recoveryKey).subarray(0, 3)])), 4)}`;

export const fingerprintCode = (digest) => groups(crockford(digest.subarray(0, 20)), 4);

/** The prefixed codes: prefix, bytes of the secret and bytes of its checksum. */
export const CODES = {
  secretKey: ['CS1', 16, 1],
  recoveryKey: ['CR1', 32, 3],
};

/** Strict decoding of a prefixed code (PROTOCOL.md §10); returns the bytes or throws `bad_code`. */
export function decodeCode(kind, code) {
  const [prefix, length, checksumLength] = CODES[kind];
  const fail = () => {
    throw new Error('bad_code');
  };
  if (!/^[0-9A-Za-z -]*$/.test(code)) fail();
  const normalized = code.toUpperCase().replace(/[ -]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (!normalized.startsWith(prefix)) fail();
  const body = normalized.slice(prefix.length);
  const total = length + checksumLength;
  if (body.length !== Math.ceil((total * 8) / 5)) fail();
  let value = 0n;
  for (const char of body) {
    const digit = CROCKFORD.indexOf(char);
    if (digit < 0) fail();
    value = (value << 5n) | BigInt(digit);
  }
  const padding = BigInt(body.length * 5 - total * 8);
  if ((value & ((1n << padding) - 1n)) !== 0n) fail();
  value >>= padding;
  const bytes = Buffer.from(value.toString(16).padStart(total * 2, '0'), 'hex');
  const data = bytes.subarray(0, length);
  if (!sha256(data).subarray(0, checksumLength).equals(bytes.subarray(length))) fail();
  return data;
}
