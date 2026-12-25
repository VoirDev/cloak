/**
 * How a record ended (`docs/client.md`):
 *
 * - `member`: a member signed its deletion;
 * - `service`: the service removed it. Nobody signed that, so show it as confirmed by no member.
 *
 * `at` is the server's word in both cases.
 */
export type NodeEnd =
  | {
      /** A member deleted it. */
      readonly by: 'member';
      /** Host user id of who did. */
      readonly userId: string;
      /** When, by the server's word. */
      readonly at: Date;
      /**
       * Whether it surely was then. `false` when a key rotation followed the deletion and this device
       * had not seen the record before: someone who lost their access could have dated it back with
       * the server's help.
       */
      readonly confirmed: boolean;
    }
  | {
      /** The service removed it; no member confirmed this. */
      readonly by: 'service';
      /** When, by the server's word. */
      readonly at: Date;
    };
