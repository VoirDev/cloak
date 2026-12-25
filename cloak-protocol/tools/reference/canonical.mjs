// Canonical encoding (PROTOCOL.md §3).

import { assert, u16, utf8, uuidBytes, hex } from './bytes.mjs';

/**
 * Builds a canonical message and records its typed fields, so vectors can show both.
 * Field types: label/str (u16 length + UTF-8), u8, u32, u64 (big-endian), flag (one byte, 0 or
 * 1), uuid (16 bytes), key32 and digest32 (exactly 32 raw bytes).
 */
export class Canonical {
  constructor() {
    this.parts = [];
    this.fields = [];
  }

  #push(type, value, bytes) {
    this.parts.push(bytes);
    this.fields.push({ type, value });
    return this;
  }

  str(type, s) {
    // Well-formed Unicode only: UTF-8 would turn a lone surrogate into U+FFFD, so two strings
    // would encode the same.
    assert(s.isWellFormed(), 'string not well-formed');
    const b = utf8(s);
    assert(b.length <= 0xffff, 'string too long');
    return this.#push(type, s, Buffer.concat([u16(b.length), b]));
  }

  label(s) {
    assert(s.startsWith('cloak/v1/'), `label ${s}`);
    return this.str('label', s);
  }

  text(s) {
    return this.str('str', s);
  }

  u8(n) {
    assert(Number.isInteger(n) && n >= 0 && n <= 0xff, 'u8');
    return this.#push('u8', n, Buffer.from([n]));
  }

  /** A flag; `unchecked` lets a negative vector carry an invalid value. */
  flag(n, unchecked = false) {
    assert(unchecked || n === 0 || n === 1, 'flag');
    return this.#push('flag', n, Buffer.from([n]));
  }

  u32(n) {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n);
    return this.#push('u32', n, b);
  }

  u64(n) {
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(BigInt(n));
    return this.#push('u64', String(n), b);
  }

  uuid(u) {
    return this.#push('uuid', u, uuidBytes(u));
  }

  key32(b) {
    assert(b.length === 32, 'key32');
    return this.#push('key32', hex(b), Buffer.from(b));
  }

  digest32(b) {
    assert(b.length === 32, 'digest32');
    return this.#push('digest32', hex(b), Buffer.from(b));
  }

  bytes() {
    return Buffer.concat(this.parts);
  }
}

/** `str` encoding: u16 length, then UTF-8 of well-formed Unicode. */
export const strBytes = (s) => {
  assert(s.isWellFormed(), 'string not well-formed');
  return Buffer.concat([u16(utf8(s).length), utf8(s)]);
};
