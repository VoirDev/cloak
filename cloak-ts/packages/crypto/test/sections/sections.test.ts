import { describe, expect, it } from 'vitest';

import {
  checkSectionOrder,
  checkSectionStanding,
  encryptSection,
  headerWriteHash,
  isSectionName,
  judgingCheckpoints,
  openSectionContent,
  signSectionWrite,
  toSectionHeader,
  writeHash,
} from '../../src/index.ts';
import { sectionCiphertextHash, sectionHeaderMessage } from '../../src/sections/sectionWrites.ts';
import {
  TRUST,
  checkpointsOf,
  errorCode,
  identityOf,
  logNamed,
  stateOf,
  writeNamed,
} from '../support/fixtures.ts';
import {
  child,
  fromHex,
  hex,
  objects,
  optionalHex,
  optionalNum,
  reasonOf,
  text,
  texts,
  toHex,
  utf8Of,
  vectors,
} from '../support/vectors.ts';

const FILE = vectors('sections.json');

describe('section writes', () => {
  it.each(objects(FILE, 'writes').map((json) => text(json, 'name')))(
    'builds, hashes and signs %s',
    (name) => {
      const { header, ciphertext, json } = writeNamed(name);
      // A malformed write has no message.
      if (json['message'] === undefined) return;
      expect(toHex(sectionHeaderMessage(header))).toBe(text(json, 'message'));
      expect(toHex(headerWriteHash(header))).toBe(text(json, 'writeHash'));
      if (
        ciphertext === undefined ||
        toHex(sectionCiphertextHash(ciphertext)) !==
          toHex(header.ciphertextHash ?? new Uint8Array())
      )
        return;
      const write = { ...header, ciphertextHash: undefined, ciphertext };
      expect(toSectionHeader(write)).toEqual(header);
      expect(writeHash(write)).toEqual(headerWriteHash(header));
    },
  );

  it('signs as the vectors do', () => {
    const { header, ciphertext } = writeNamed('shared/general-1');
    const writer = identityOf(header.writerUserId, header.writerKeyVersion);
    expect(signSectionWrite({ ...header, ciphertext }, writer.signingSeed)).toEqual(
      header.signature,
    );
  });
});

describe('standing', () => {
  it.each(
    objects(FILE, 'cases').map(
      (json) =>
        [
          `${text(json, 'write')} in ${text(json, 'log')}: ${String(json['reason'])}`,
          json,
        ] as const,
    ),
  )('judges %s', (_, json) => {
    const vectorLog = logNamed(text(json, 'log'));
    const log = stateOf(vectorLog);
    const { header } = writeNamed(text(json, 'write'));
    const options = { trust: TRUST, checkpoints: checkpointsOf(vectorLog) };
    const result = checkSectionStanding(header, log, options);
    expect(result.ok ? undefined : result.reason).toBe(reasonOf(json));
    if (!result.ok) return;
    expect(result.writeHash).toEqual(headerWriteHash(header));
    // A deletion that a checkpoint follows only says why the section is gone.
    const isFixed = judgingCheckpoints(log, header.logSeq) !== undefined;
    expect(result.raisesMark).toBe(!(header.deleted && isFixed));
    expect(checkSectionStanding(header, log, { ...options, stoodBefore: true })).toEqual(result);
  });

  it('refuses a write served with another hash', () => {
    const json = child(FILE, 'servedWithAnotherHash');
    const vectorLog = logNamed(text(json, 'log'));
    const { header } = writeNamed(text(json, 'write'));
    const result = checkSectionStanding(header, stateOf(vectorLog), {
      trust: TRUST,
      checkpoints: checkpointsOf(vectorLog),
      servedWriteHash: hex(json, 'servedWriteHash'),
    });
    expect(result).toEqual({ ok: false, reason: reasonOf(json) });
  });

  it('refuses a write by keys the reader does not trust, and one of another vault', () => {
    const vectorLog = logNamed('personal');
    const log = stateOf(vectorLog);
    const { header } = writeNamed('personal/general-1');
    const options = { trust: TRUST, checkpoints: checkpointsOf(vectorLog) };
    expect(
      checkSectionStanding(header, log, { ...options, trust: { chainsOf: () => [] } }),
    ).toEqual({ ok: false, reason: 'not_an_editor' });
    const { vaultId } = logNamed('shared');
    expect(checkSectionStanding({ ...header, vaultId }, log, options)).toEqual({
      ok: false,
      reason: 'not_a_head',
    });
  });

  it('does not judge a write without what its checkpoints hold', () => {
    const log = stateOf(logNamed('personal'));
    const { header } = writeNamed('personal/general-1');
    const options = { trust: TRUST, checkpoints: new Map() };
    expect(() => checkSectionStanding(header, log, options)).toThrow(RangeError);
  });
});

describe('content', () => {
  it.each(
    objects(FILE, 'contents').map(
      (json, index) => [`${String(index)} ${String(json['reason'])}`, json] as const,
    ),
  )('is opened as in case %s', (_, json) => {
    const log = stateOf(logNamed(text(json, 'log')));
    const { header, ciphertext } = writeNamed(text(json, 'write'));
    const served = optionalHex(json, 'ciphertext') ?? ciphertext;
    if (served === undefined) throw new Error('ciphertext');
    const key = texts(json, 'vaultKeys').map(fromHex)[header.vaultKeyVersion - 1];
    const result = openSectionContent(header, served, log, key);
    expect(result.ok ? undefined : result.reason).toBe(reasonOf(json));
    if (result.ok) expect(new TextDecoder().decode(result.content)).toBe(text(json, 'contentUtf8'));
  });

  it('refuses a key the log does not commit to', () => {
    const log = stateOf(logNamed('personal'));
    const { header, ciphertext = new Uint8Array() } = writeNamed('personal/general-1');
    expect(openSectionContent(header, ciphertext, log, new Uint8Array(32))).toEqual({
      ok: false,
      reason: 'key_unavailable',
    });
  });

  it('is never written unless it is JSON', () => {
    const { header } = writeNamed('personal/general-1');
    const key = new Uint8Array(32).fill(1);
    for (const content of [
      utf8Of('{'),
      utf8Of(''),
      utf8Of('\uFEFF{}'),
      Uint8Array.of(0x22, 0xff, 0x22),
    ])
      expect(errorCode(() => encryptSection(key, header, content))).toBe('invalid_format');
    expect(encryptSection(key, header, utf8Of('{}'))).toHaveLength(41 + 256);
  });
});

describe('section marks', () => {
  it.each(objects(FILE, 'marks'))('judge $next after $seen', (json) => {
    const seen = writeNamed(text(json, 'seen')).header;
    const next = writeNamed(text(json, 'next')).header;
    const mark = { ...seen, writeHash: headerWriteHash(seen) };
    const logSeq = optionalNum(json, 'nextLogSeq') ?? next.logSeq;
    const write = { ...next, logSeq, writeHash: headerWriteHash(next) };
    expect(checkSectionOrder(mark, write)).toBe(reasonOf(json));
    expect(checkSectionOrder(undefined, write)).toBeUndefined();
  });
});

describe('section names', () => {
  it('have one form', () => {
    for (const name of ['a', 'general', 'a_1', 'a'.repeat(64)])
      expect(isSectionName(name)).toBe(true);
    for (const name of ['', '1a', '_a', 'A', 'a-b', 'a.b', 'a'.repeat(65), 'a\n'])
      expect(isSectionName(name)).toBe(false);
  });
});
