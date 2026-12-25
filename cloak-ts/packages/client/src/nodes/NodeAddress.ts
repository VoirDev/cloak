/** Where a record's secrets live. Store it in your own row before you create the record. */
export interface NodeAddress {
  /** The vault. */
  readonly vaultId: string;
  /** The node, made with `newNodeId()`. */
  readonly nodeId: string;
}
