/**
 * Why a Cloak cryptographic operation failed.
 *
 * - `decryption_failed`: wrong key, wrong context or tampered data; never says which.
 * - `invalid_format`: a blob, key, bundle, id or text has the wrong size, form or format version.
 * - `bad_padding`: decrypted content is not padded as the protocol requires.
 * - `bad_code`: a human-readable code has a typo, a wrong prefix, padding bits or a bad checksum.
 * - `invalid_kdf`: stored Argon2id parameters are outside the protocol's bounds.
 */
export type CloakCryptoErrorCode =
  'decryption_failed' | 'invalid_format' | 'bad_padding' | 'bad_code' | 'invalid_kdf';

/** Failure of a Cloak cryptographic operation. Messages never contain key material. */
export class CloakCryptoError extends Error {
  /** Stable discriminant. */
  readonly code: CloakCryptoErrorCode;
  /**
   * What an application does with it: `user` for a mistyped code, `attack_possible` for KDF
   * parameters that would weaken the password, and `app` for the rest.
   */
  readonly kind: 'user' | 'attack_possible' | 'app';

  /**
   * @param code Stable discriminant.
   * @param message Explanation without secrets.
   * @param options Standard error options, to keep the underlying `cause`.
   */
  constructor(code: CloakCryptoErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'CloakCryptoError';
    this.code = code;
    this.kind = code === 'bad_code' ? 'user' : code === 'invalid_kdf' ? 'attack_possible' : 'app';
  }
}

/**
 * Tells whether a value is a {@link CloakCryptoError}.
 *
 * @param error Caught value.
 * @returns Whether it is a Cloak crypto error.
 */
export function isCloakCryptoError(error: unknown): error is CloakCryptoError {
  return error instanceof CloakCryptoError;
}
