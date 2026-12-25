import { describe, expect, it } from 'vitest';

import {
  fromRecoveryKeyCode,
  fromSecretKeyCode,
  toRecoveryKeyCode,
  toSecretKeyCode,
} from '../../src/index.ts';
import { errorCode } from '../support/fixtures.ts';
import {
  hex,
  objects,
  reasonOf,
  text,
  texts,
  toHex,
  vectors,
  type Json,
} from '../support/vectors.ts';

const TEXT = vectors('text.json');

/** Writes and reads the code of a kind. */
const CODES = {
  secretKey: { write: toSecretKeyCode, read: fromSecretKeyCode },
  recoveryKey: { write: toRecoveryKeyCode, read: fromRecoveryKeyCode },
} as const;

/** The functions for a vector's kind. */
const codeOf = (json: Json) => CODES[text(json, 'kind') as keyof typeof CODES];

describe('human-readable codes', () => {
  it.each(objects(TEXT, 'codes').map((vector) => [text(vector, 'kind'), vector] as const))(
    'write and read a %s, however it is typed',
    (_, vector) => {
      const { write, read } = codeOf(vector);
      const code = text(vector, 'code');
      expect(write(hex(vector, 'bytes'))).toBe(code);
      for (const typed of [code, ...texts(vector, 'alsoAccepted')])
        expect(toHex(read(typed))).toBe(text(vector, 'bytes'));
    },
  );

  it.each(objects(TEXT, 'negatives').map((vector) => [text(vector, 'name'), vector] as const))(
    'refuse %s',
    (_, vector) => {
      expect(errorCode(() => codeOf(vector).read(text(vector, 'code')))).toBe(reasonOf(vector));
    },
  );
});
