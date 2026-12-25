import { afterEach, describe, expect, it, vi } from 'vitest';

import { createServerInfo } from '../../src/api/ServerInfo.ts';
import { createApi } from '../../src/api/transport.ts';

const LIMITS = {
  maxRequestBytes: 1,
  maxPageSize: 1,
  maxIndexPageSize: 1,
  maxPageBytes: 1,
  maxSectionsPerNode: 1,
  maxSectionsPerVault: 1,
  maxStoredEntriesPerVault: 1,
  maxChangesPerRequest: 1,
};

afterEach(() => {
  vi.useRealTimers();
});

describe('what the server says of itself', () => {
  it('is asked once, and its clock dates statements on a device whose clock is wrong', async () => {
    vi.useFakeTimers({ now: Date.parse('2001-01-01T00:00:00Z'), toFake: ['Date'] });
    const serverNow = Date.parse('2030-01-01T00:00:00Z');
    let asked = 0;
    const server = createServerInfo(
      createApi({
        baseUrl: 'http://cloak.test/cloak/v1',
        fetch: () => {
          asked += 1;
          if (asked === 1) return Promise.reject(new TypeError('offline'));
          return Promise.resolve(
            Response.json({ now: new Date(serverNow).toISOString(), limits: LIMITS }),
          );
        },
      }),
    );
    await expect(server.limits()).rejects.toMatchObject({ code: 'network_error' });
    expect(await server.limits()).toEqual(LIMITS);
    expect(await server.notAfter()).toBe(serverNow / 1000 + 300);
    vi.advanceTimersByTime(10_000);
    expect(await server.notAfter()).toBe(serverNow / 1000 + 310);
    expect(asked).toBe(2);
    await server.notAfter(true);
    expect(asked).toBe(3);
  });
});
