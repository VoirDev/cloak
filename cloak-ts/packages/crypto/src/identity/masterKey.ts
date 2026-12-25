import { argon2id } from 'hash-wasm';

import { CloakCryptoError } from '../CloakCryptoError.ts';
import { isWellFormed, utf8, uuidBytes, xorBytes } from '../primitives/bytes.ts';
import { hkdf } from '../primitives/hkdf.ts';
import { LABELS } from '../primitives/labels.ts';

/** Argon2id parameters stored with an identity (`PROTOCOL.md` §5.3). */
export interface KdfParams {
  /** 16 random bytes. */
  readonly salt: Uint8Array;
  /** Memory cost in KiB, within {@link KDF_LIMITS}. */
  readonly memoryKib: number;
  /** Iterations, within {@link KDF_LIMITS}. */
  readonly iterations: number;
  /** Lanes; suite 1 accepts only 1. Typed wider because the value comes from the server. */
  readonly parallelism: number;
}

/** Bounds a client checks before deriving anything, so a server cannot weaken or stall it. */
const KDF_LIMITS = {
  /** Least memory, in KiB. */
  minMemoryKib: 65_536,
  /** Most memory, in KiB. */
  maxMemoryKib: 1_048_576,
  /** Fewest iterations. */
  minIterations: 2,
  /** Most iterations. */
  maxIterations: 10,
} as const;

/** Argon2id cost for new identities: 64 MiB and 3 iterations. */
export const DEFAULT_KDF_COST = { memoryKib: 65_536, iterations: 3 } as const;

/**
 * Checks Argon2id parameters against {@link KDF_LIMITS}.
 *
 * @param kdf Parameters, usually as the server returned them.
 * @throws {CloakCryptoError} `invalid_kdf` when they are outside the bounds or not suite 1's.
 */
export function requireKdfParams(kdf: KdfParams): void {
  const inBounds =
    Number.isInteger(kdf.memoryKib) &&
    Number.isInteger(kdf.iterations) &&
    kdf.memoryKib >= KDF_LIMITS.minMemoryKib &&
    kdf.memoryKib <= KDF_LIMITS.maxMemoryKib &&
    kdf.iterations >= KDF_LIMITS.minIterations &&
    kdf.iterations <= KDF_LIMITS.maxIterations &&
    kdf.parallelism === 1 &&
    kdf.salt.length === 16;
  if (!inBounds) throw new CloakCryptoError('invalid_kdf', 'KDF parameters are out of bounds');
}

/**
 * Computes `passwordKey = Argon2id(UTF-8(NFKC(password)), salt, …)` (`PROTOCOL.md` §5.3), the slow
 * half of the master key. {@link derivePasswordKey} does it in the calling thread; a client may run
 * it elsewhere, such as in a Web Worker, as long as it computes exactly this.
 *
 * @param password Master password, as typed.
 * @param kdf Parameters, already checked against {@link KDF_LIMITS}.
 * @returns 32 bytes.
 */
export type PasswordHasher = (password: string, kdf: KdfParams) => Promise<Uint8Array>;

/**
 * Computes `passwordKey` in the calling thread (`PROTOCOL.md` §5.3).
 *
 * @param password Master password, as typed; normalized to NFKC here.
 * @param kdf Parameters; checked against {@link KDF_LIMITS} first.
 * @returns The 32-byte password key.
 * @throws {CloakCryptoError} `invalid_kdf` for parameters out of bounds; `invalid_format` for a
 *   password that is not well-formed Unicode.
 */
export async function derivePasswordKey(password: string, kdf: KdfParams): Promise<Uint8Array> {
  requireKdfParams(kdf);
  requirePassword(password);
  return argon2id({
    password: utf8(password.normalize('NFKC')),
    salt: kdf.salt,
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memoryKib,
    hashLength: 32,
    outputType: 'binary',
  });
}

/** Inputs of {@link deriveMasterKey}. */
export interface DeriveMasterKeyOptions {
  /** Master password, as typed. */
  readonly password: string;
  /** 16-byte secret key. */
  readonly secretKey: Uint8Array;
  /** Owner of the identity; binds the derivation to the account. */
  readonly userId: string;
  /** Stored KDF parameters. */
  readonly kdf: KdfParams;
  /** Where Argon2id runs; {@link derivePasswordKey}, in the calling thread, by default. */
  readonly passwordHasher?: PasswordHasher | undefined;
}

/**
 * Derives the master key from the password and the device-held secret key (`PROTOCOL.md` §5.3):
 * `Argon2id(NFKC(password)) XOR HKDF(secretKey, salt = userId)`. Neither secret alone is enough.
 *
 * @param options Password, secret key, user and KDF parameters.
 * @returns The 32-byte master key.
 * @throws {CloakCryptoError} `invalid_kdf` for parameters out of bounds; `invalid_format` for a
 *   secret key that is not 16 bytes or a password that is not well-formed Unicode.
 */
export async function deriveMasterKey(options: DeriveMasterKeyOptions): Promise<Uint8Array> {
  const { password, secretKey, userId, kdf } = options;
  requireKdfParams(kdf);
  requirePassword(password);
  if (secretKey.length !== 16)
    throw new CloakCryptoError('invalid_format', 'Secret keys have 16 bytes');
  const passwordKey = await (options.passwordHasher ?? derivePasswordKey)(password, kdf);
  if (!(passwordKey instanceof Uint8Array) || passwordKey.length !== 32)
    throw new CloakCryptoError('invalid_format', 'A password key has 32 bytes');
  const material = secretKeyMaterial(secretKey, userId);
  const masterKey = xorBytes(passwordKey, material);
  passwordKey.fill(0);
  material.fill(0);
  return masterKey;
}

/**
 * Fails for an empty password, and unless one is well-formed Unicode, since UTF-8 would silently
 * change any other.
 */
function requirePassword(password: string): void {
  if (password === '' || !isWellFormed(password))
    throw new CloakCryptoError('invalid_format', 'A password is well-formed Unicode, not empty');
}

/**
 * The secret key's contribution to the master key.
 *
 * @param secretKey 16-byte secret key.
 * @param userId Owner.
 * @returns `HKDF(secretKey, salt = userId, "cloak/v1/secret-key")`.
 */
function secretKeyMaterial(secretKey: Uint8Array, userId: string): Uint8Array {
  return hkdf(secretKey, uuidBytes(userId), LABELS.secretKey);
}
