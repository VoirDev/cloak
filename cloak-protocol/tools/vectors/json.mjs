// How entries, writes and keys are written into the vector files.

import { hex } from '../reference/bytes.mjs';
import { leafData } from '../reference/merkle.mjs';
import { keysDigest, logMessage, nodeDeletionMessage, sectionWriteMessage } from '../reference/messages.mjs';

/** Bytes as hex, everywhere in a value; absent fields are left out by JSON itself. */
export const encoded = (value) => {
  if (Buffer.isBuffer(value)) return hex(value);
  if (value instanceof Map) return encoded(Object.fromEntries(value));
  if (Array.isArray(value)) return value.map(encoded);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined).map(([k, v]) => [k, encoded(v)]));
};

export const messageJson = (message) => ({ fields: message.fields, message: hex(message.bytes()) });

export const identityJson = (id) => encoded({ ...id, keysDigest: keysDigest(id) });

export function entryJson(e) {
  const { previousHash, entryHash, signature, confirmation, checkpointLeaves, unencodable, ...entry } = e;
  return encoded({
    entry,
    previousHash,
    ...(unencodable ? {} : messageJson(logMessage(e))),
    entryHash,
    signature,
    confirmation,
    checkpointLeaves: checkpointLeaves?.map((l) => ({ ...l, leafData: leafData(l) })),
  });
}

export function writeJson(w) {
  const { ciphertext, content, writeHash, signature, ...header } = w;
  return encoded({ header, ...messageJson(sectionWriteMessage(w)), writeHash, signature, ciphertext });
}

export function deletionJson(d) {
  const { sections, signature, ...header } = d;
  return encoded({ header, ...messageJson(nodeDeletionMessage(d)), signature, sections });
}
