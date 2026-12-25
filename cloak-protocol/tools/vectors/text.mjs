// text.json: human-readable codes (PROTOCOL.md §10).

import { EMPTY, assert, fixture, fromHex, hex, utf8 } from '../reference/bytes.mjs';
import { CROCKFORD, crockford, decodeCode, fingerprintCode, groups, recoveryKeyCode, secretKeyCode } from '../reference/codes.mjs';
import { fingerprintMessage, keysDigest } from '../reference/messages.mjs';
import { identityJson } from './json.mjs';
import { alice } from './people.mjs';

export function textVectors() {
  const secretKey = fixture('alice-secret-key', 16);
  const codes = [
    { kind: 'secretKey', bytes: secretKey, code: secretKeyCode(secretKey) },
    { kind: 'recoveryKey', bytes: alice.recoveryKey, code: recoveryKeyCode(alice.recoveryKey) },
  ].map(({ kind, bytes, code }) => {
    // Typed in lowercase without separators, with O for 0 and I or L for 1, in the prefix as well.
    const typed = code.replaceAll('-', '').replaceAll('0', 'o').replace('1', 'l').replaceAll('1', 'I').toLowerCase();
    const alsoAccepted = [typed, ` ${code.replaceAll('-', ' ')} `];
    for (const c of [code, ...alsoAccepted]) assert(decodeCode(kind, c).equals(bytes), `${kind} round trip of ${c}`);
    return { kind, bytes: hex(bytes), code, alsoAccepted };
  });
  const [secret, recovery] = codes.map((c) => c.code);

  // 17 bytes are 136 bits in 28 characters, so the last one carries four padding bits.
  const body = secret.slice(4).replaceAll('-', '');
  const padded = groups(body.slice(0, -1) + CROCKFORD[CROCKFORD.indexOf(body.at(-1)) | 1], 4);
  const swapped = CROCKFORD[(CROCKFORD.indexOf(secret[5]) + 1) % 32];
  const negatives = [
    { name: 'wrong-checksum', kind: 'secretKey', code: `${secret.slice(0, 5)}${swapped}${secret.slice(6)}` },
    { name: 'padding-bits', kind: 'secretKey', code: `CS1-${padded}` },
    { name: 'no-prefix', kind: 'secretKey', code: secret.slice(4) },
    { name: 'recovery-code-for-a-secret-key', kind: 'secretKey', code: recovery },
    { name: 'secret-code-for-a-recovery-key', kind: 'recoveryKey', code: secret },
    { name: 'too-short', kind: 'recoveryKey', code: recovery.slice(0, -2) },
    { name: 'too-long', kind: 'recoveryKey', code: `${recovery}0` },
    { name: 'letter-outside-the-alphabet', kind: 'secretKey', code: `${secret.slice(0, 5)}U${secret.slice(6)}` },
    { name: 'other-separator', kind: 'secretKey', code: secret.replaceAll('-', '_') },
    { name: 'letter-that-only-uppercases-to-ascii', kind: 'secretKey', code: secret.replace('S', 'ſ') },
  ].map((n) => {
    let reason = null;
    try {
      decodeCode(n.kind, n.code);
    } catch (error) {
      reason = error.message;
    }
    assert(reason === 'bad_code', `code ${n.name}`);
    return { ...n, reason };
  });

  return {
    description:
      'Human-readable codes (PROTOCOL.md §10): Crockford base32, the two prefixed codes and the fingerprint. Decode each `code` and `alsoAccepted` ' +
      'to `bytes`; every negative is refused with `reason`.',
    crockford: ['', hex(utf8('f')), hex(utf8('foobar')), 'ffffffffff'].map((input) => ({
      input, expected: crockford(input === '' ? EMPTY : fromHex(input)),
    })),
    codes,
    fingerprint: {
      identity: identityJson(alice),
      message: hex(fingerprintMessage(alice).bytes()),
      digest: hex(keysDigest(alice)),
      code: fingerprintCode(keysDigest(alice)),
    },
    negatives,
  };
}
