/**
 * Tags: how a wallet finds, from its secret alone, every vector account it
 * gave a key.
 *
 * The transaction that gives an account the wallet's key number `index`, the
 * first `initialize` of a new account or a `migrate`, carries
 * {@link createTagInstruction} for `tag(secret, index)`. Every RPC indexes the
 * addresses a transaction names, and nobody but the wallet names its tags, so
 * {@link fetchTagged} reads back exactly the wallet's accounts and the key each
 * was given. A migration keeps the address, so an account is found under every
 * key it ever had. Without the secret, a tag is an address like any other.
 */
import { Connection, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";

import { exactly, sha256, view } from "./bytes.js";

/** Unused tags in a row after which {@link fetchTagged} stops: as many as a wallet may skip. */
export const TAG_GAP = 20;

/** The tag of the wallet's key number `index`: an address no account is at. */
export function tag(secret: Uint8Array, index: number): PublicKey {
  const le = new Uint8Array(4);
  view(le).setUint32(0, index, true);
  return new PublicKey(sha256(new TextEncoder().encode("vector:tag"), exactly(32, secret, "A tag secret"), le));
}

/**
 * An instruction that moves nothing and names `tag`, then `vector`: a transfer
 * of 0 lamports from `payer` to itself. 150 compute units, in any transaction.
 */
export function createTagInstruction(payer: PublicKey, tag: PublicKey, vector: PublicKey): TransactionInstruction {
  const transfer = SystemProgram.transfer({ fromPubkey: payer, toPubkey: payer, lamports: 0 });
  transfer.keys.push(
    { pubkey: tag, isSigner: false, isWritable: false },
    { pubkey: vector, isSigner: false, isWritable: false }
  );
  return transfer;
}

/**
 * Every account the wallet of `secret` gave a key, with that key's index, in
 * the order of the keys: an account that migrated is there once per key. One
 * that closed is too: {@link fetchVectorAccount} tells which still are.
 */
export async function fetchTagged(
  connection: Connection,
  secret: Uint8Array
): Promise<{ index: number; vector: PublicKey }[]> {
  const found: { index: number; vector: PublicKey }[] = [];
  for (let index = 0, unused = 0; unused < TAG_GAP; index++) {
    const t = tag(secret, index);
    const signatures = await connection.getSignaturesForAddress(t);
    unused = signatures.length ? 0 : unused + 1;
    const vectors = new Set<string>();
    for (const { signature, err } of signatures.reverse()) {
      if (err) continue;
      const tx = await connection.getTransaction(signature, { maxSupportedTransactionVersion: 1 });
      if (!tx) continue;
      const { staticAccountKeys, compiledInstructions } = tx.transaction.message;
      const loaded = tx.meta?.loadedAddresses;
      const keys = [...staticAccountKeys, ...(loaded?.writable ?? []), ...(loaded?.readonly ?? [])];
      for (const { programIdIndex, accountKeyIndexes: named } of compiledInstructions) {
        // The tag instruction names the payer twice, then the tag, then the account.
        if (!keys[programIdIndex].equals(SystemProgram.programId) || named.length !== 4) continue;
        if (keys[named[2]].equals(t)) vectors.add(keys[named[3]].toBase58());
      }
    }
    for (const vector of vectors) found.push({ index, vector: new PublicKey(vector) });
  }
  return found;
}
