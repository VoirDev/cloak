/**
 * What an application does with an error, or with a refused section:
 *
 * - `wait`: try again later; the server is busy or unreachable, or someone else has to act;
 * - `user`: the user can solve it, such as a mistyped code or an edit by someone else;
 * - `access_ended`: something ended honestly, such as a removal or a deletion;
 * - `attack_possible`: a signature, a log or a history does not hold; warn, never retry silently;
 * - `app`: the application or the setup is wrong.
 */
export type CloakErrorKind = 'wait' | 'user' | 'access_ended' | 'attack_possible' | 'app';
