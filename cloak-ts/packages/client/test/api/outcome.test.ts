import { describe, expect, it } from 'vitest';

import { isOutcomeOpen, settled } from '../../src/api/outcome.ts';
import { CloakApiError } from '../../src/errors/CloakApiError.ts';

const LOST = new CloakApiError(0, { code: 'network_error' });
const REFUSED = new CloakApiError(409, { code: 'log_conflict' });

/** Runs a change whose requests end in turn as given, and whose state is there from a look on. */
async function attempt(ends: readonly (CloakApiError | 'done')[], thereFrom = Infinity) {
  const calls: string[] = [];
  let looks = 0;
  const outcome = await settled<string>({
    send: () => {
      const end = ends[calls.filter((call) => call === 'send').length];
      calls.push('send');
      if (end === undefined) throw new Error('Sent too often');
      return end === 'done' ? Promise.resolve('sent') : Promise.reject(end);
    },
    look: () => {
      calls.push('look');
      looks += 1;
      return Promise.resolve(looks >= thereFrom ? 'found' : undefined);
    },
    refusedWhenDone: ['already_exists'],
  }).catch((error: unknown) => error);
  return { calls, outcome };
}

describe('a change whose outcome is open', () => {
  it('is looked for, and sent once more only when it is not there', async () => {
    expect(await attempt(['done'])).toEqual({ calls: ['send'], outcome: 'sent' });
    expect(await attempt([LOST], 1)).toEqual({ calls: ['send', 'look'], outcome: 'found' });
    expect(await attempt([LOST, 'done'])).toEqual({
      calls: ['send', 'look', 'send'],
      outcome: 'sent',
    });
  });

  it('is looked for again when the repeated request fails in any way', async () => {
    const calls = ['send', 'look', 'send', 'look'];
    expect(await attempt([LOST, REFUSED], 2)).toEqual({ calls, outcome: 'found' });
    expect(await attempt([LOST, LOST])).toEqual({ calls, outcome: LOST });
  });

  it('is settled by a refusal, but for one an applied attempt causes', async () => {
    expect(await attempt([REFUSED])).toEqual({ calls: ['send'], outcome: REFUSED });
    const exists = new CloakApiError(409, { code: 'already_exists' });
    expect(await attempt([exists], 1)).toEqual({ calls: ['send', 'look'], outcome: 'found' });
    expect(await attempt([exists])).toEqual({ calls: ['send', 'look'], outcome: exists });
  });

  it('is open without an answer of Cloak’s that says otherwise', () => {
    const isOpen = (status: number, code?: string): boolean =>
      isOutcomeOpen(new CloakApiError(status, code === undefined ? '<html>' : { code }));
    expect(isOpen(0, 'network_error')).toBe(true);
    expect(isOpen(500, 'internal_error')).toBe(true);
    expect(isOpen(200)).toBe(true);
    expect(isOpen(404)).toBe(true);
    expect(isOpen(503, 'busy')).toBe(false);
    expect(isOpen(429, 'rate_limited')).toBe(false);
    expect(isOpen(403, 'role_required')).toBe(false);
    expect(isOutcomeOpen(new Error('ours'))).toBe(false);
  });
});
