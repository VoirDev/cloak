import { describe, expect, it } from 'vitest';

import { nodePage } from '../../src/api/shapes.ts';

const ID = '0192f5a3-0000-7aaa-8bbb-0123456789cd';

describe('the answer about a node', () => {
  const END = { nodeId: ID, changeSeq: 1, endedAt: '2026-01-01T00:00:00Z' };
  const answer = (more: object): unknown => ({ vaultId: ID, nodeId: ID, sections: [], ...more });

  it('takes an end with or without the deletion a member signed', () => {
    expect(nodePage.safeParse(answer({ end: END })).success).toBe(true);
    const signed = {
      logSeq: 1,
      logHeadHash: 'A'.repeat(43),
      sectionsDigest: 'A'.repeat(43),
      writerUserId: ID,
      writerKeyVersion: 1,
      signature: 'A'.repeat(87),
    };
    expect(nodePage.safeParse(answer({ end: { ...END, deletion: signed } })).success).toBe(true);
    for (const name of Object.keys(signed)) {
      const deletion = { ...signed, [name]: undefined };
      expect(nodePage.safeParse(answer({ end: { ...END, deletion } })).success, name).toBe(false);
    }
  });
});
