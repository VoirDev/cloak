import type { NodeEnd } from '../nodes/NodeEnd.ts';
import type { CloakErrorKind } from './CloakErrorKind.ts';

/**
 * The record was deleted, or removed by the service. Nothing was written; keep what the user typed on screen, so they can save it elsewhere.
 */
export class CloakNodeEndedError extends Error {
  /** What an application does with it. */
  readonly kind: CloakErrorKind = 'access_ended';
  /** The vault it was in. */
  readonly vaultId: string;
  /** The node. */
  readonly nodeId: string;
  /** How it ended. */
  readonly ended: NodeEnd;

  /**
   * @param vaultId The vault it was in.
   * @param nodeId The node.
   * @param ended How it ended.
   */
  constructor(vaultId: string, nodeId: string, ended: NodeEnd) {
    super('The record ended here');
    this.name = 'CloakNodeEndedError';
    this.vaultId = vaultId;
    this.nodeId = nodeId;
    this.ended = ended;
  }
}
