#!/usr/bin/env node
// Writes the Cloak protocol v1 test vectors.
//
// `reference/` implements PROTOCOL.md on Node.js >= 24 alone, without packages; `vectors/` builds
// the cases of each file with it. Primitives are checked against published known-answer tests, and
// every case against the reference implementation, before anything is written.
//
// Usage: node generate-vectors.mjs [output-directory]
// Default output: ../test-vectors/v1 next to this script.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { SUITE } from './reference/messages.mjs';
import { selfTest } from './reference/selfTest.mjs';
import { aeadVectors } from './vectors/aead.mjs';
import { checkpointVectors } from './vectors/checkpoints.mjs';
import { encodingVectors } from './vectors/encoding.mjs';
import { hpkeVectors } from './vectors/hpke.mjs';
import { identityVectors } from './vectors/identity.mjs';
import { kdfVectors } from './vectors/kdf.mjs';
import { sectionVectors } from './vectors/sections.mjs';
import { signatureVectors } from './vectors/signatures.mjs';
import { textVectors } from './vectors/text.mjs';
import { vaultLogVectors } from './vectors/vaultLog.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(process.argv[2] ?? path.join(here, '..', 'test-vectors', 'v1'));

selfTest();

const files = {
  'encoding.json': encodingVectors(),
  'text.json': textVectors(),
  'kdf.json': kdfVectors(),
  'aead.json': aeadVectors(),
  'hpke.json': hpkeVectors(),
  'signatures.json': signatureVectors(),
  'identity.json': identityVectors(),
  'vault-log.json': vaultLogVectors(),
  'checkpoints.json': checkpointVectors(),
  'sections.json': sectionVectors(),
};

fs.mkdirSync(outDir, { recursive: true });
for (const stale of fs.readdirSync(outDir)) {
  if (stale.endsWith('.json') && !(stale in files)) fs.rmSync(path.join(outDir, stale));
}
for (const [name, content] of Object.entries(files)) {
  const body = { protocolVersion: 1, cryptoSuite: SUITE, generator: 'cloak-protocol/tools/generate-vectors.mjs', ...content };
  fs.writeFileSync(path.join(outDir, name), `${JSON.stringify(body, null, 2)}\n`);
}
console.log(`Self-tests passed. Wrote ${Object.keys(files).length} files to ${outDir}`);
