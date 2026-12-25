import { describe, expect, it } from 'vitest';

import { CloakSessionClosedError } from '../src/errors/CloakSessionClosedError.ts';
import { SessionGate } from '../src/SessionGate.ts';

describe('the session gate', () => {
  it('turns new operations away at once, and waits for running ones', async () => {
    const gate = new SessionGate();
    let resolve: (value: string) => void = () => undefined;
    const running = gate.run(
      () =>
        new Promise<string>((done) => {
          resolve = done;
        }),
    );
    gate.shut(new CloakSessionClosedError('user_forgotten'));
    let isIdle = false;
    const idle = gate.idle().then(() => {
      isIdle = true;
    });

    await expect(gate.run(() => Promise.resolve('late'))).rejects.toMatchObject({
      name: 'CloakSessionClosedError',
      reason: 'user_forgotten',
    });
    expect(isIdle).toBe(false);
    resolve('done');
    // A change the server confirmed is not lost to the close.
    await expect(running).resolves.toBe('done');
    await idle;
    expect(isIdle).toBe(true);
  });

  it('gives the first reason to whatever it cut off', async () => {
    const gate = new SessionGate();
    const cut = gate.run(
      () =>
        new Promise((_, reject) => {
          gate.ended.addEventListener('abort', () => {
            reject(new TypeError('cut off'));
          });
        }),
    );
    gate.shut(new CloakSessionClosedError('keys_replaced'));
    gate.shut(new CloakSessionClosedError('closed'));
    await expect(cut).rejects.toMatchObject({ reason: 'keys_replaced' });
    await gate.idle();
  });

  it('passes other failures on and is idle after them', async () => {
    const gate = new SessionGate();
    await expect(gate.run(() => Promise.reject(new Error('boom')))).rejects.toThrow('boom');
    await gate.idle();
  });
});
