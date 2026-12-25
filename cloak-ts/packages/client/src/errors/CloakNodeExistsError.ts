import type { NodeAddress } from '../nodes/NodeAddress.ts';
import type { CloakErrorKind } from './CloakErrorKind.ts';

/** Records to create exist already with other content. Nothing was made; open them instead. */
export class CloakNodeExistsError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'user';
  /** The records that exist. */
  readonly nodes: readonly NodeAddress[];

  /** @param nodes The records that exist. */
  constructor(nodes: readonly NodeAddress[]) {
    super('A record with this id exists with other content');
    this.name = 'CloakNodeExistsError';
    this.nodes = nodes;
  }
}
