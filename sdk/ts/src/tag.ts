/**
 * Tags: every vector account of a wallet, from the wallet's address alone.
 *
 * A transaction carries {@link createTagInstruction}, signed by the wallet, to
 * list an account under it: when it creates the account, or later, for an
 * account it takes over. A migration keeps the address, so an account stays
 * listed whatever key it holds. Every RPC indexes the addresses a transaction
 * names, so {@link fetchTagged} is one query for the wallet's tag. Only the
 * wallet's signature lists an account under it: anyone can name its tag, and
 * whatever else names it is ignored.
 */
import { Connection, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";

import { sha256 } from "./bytes.js";

/** The tag of `owner`: an address no account is at, that its tag instructions name. */
export const tag = (owner: PublicKey) => new PublicKey(sha256(new TextEncoder().encode("vector:tag"), owner.toBytes()));

/**
 * List `vector` under `owner`, who signs: a transfer of 0 lamports from
 * `owner` to itself, naming its tag, then `vector`. 150 compute units, in any
 * transaction.
 */
export function createTagInstruction(owner: PublicKey, vector: PublicKey): TransactionInstruction {
  const transfer = SystemProgram.transfer({ fromPubkey: owner, toPubkey: owner, lamports: 0 });
  transfer.keys.push(
    { pubkey: tag(owner), isSigner: false, isWritable: false },
    { pubkey: vector, isSigner: false, isWritable: false }
  );
  return transfer;
}

/**
 * Every account listed under `owner`, oldest first. One that migrated is
 * there, at the address it keeps; one that closed is too:
 * {@link fetchVectorAccount} reads what each holds now.
 */
export async function fetchTagged(connection: Connection, owner: PublicKey): Promise<PublicKey[]> {
  const t = tag(owner);
  const signatures: string[] = [];
  for (let page = await connection.getSignaturesForAddress(t); page.length;) {
    signatures.push(...page.filter(({ err }) => !err).map(({ signature }) => signature));
    page = await connection.getSignaturesForAddress(t, { before: page[page.length - 1].signature });
  }
  const listed = new Set<string>();
  // A transaction that landed moved lamports from the owner: the owner signed it.
  const txs = await connection.getTransactions(signatures.reverse(), { maxSupportedTransactionVersion: 1 });
  for (const tx of txs) {
    if (!tx) continue;
    const { staticAccountKeys, compiledInstructions } = tx.transaction.message;
    const loaded = tx.meta?.loadedAddresses;
    const keys = [...staticAccountKeys, ...(loaded?.writable ?? []), ...(loaded?.readonly ?? [])];
    for (const { programIdIndex, accountKeyIndexes: named } of compiledInstructions) {
      // A tag instruction: the owner twice, then its tag, then the account.
      if (!keys[programIdIndex].equals(SystemProgram.programId) || named.length !== 4) continue;
      const [from, to, tagged, vector] = named.map((i) => keys[i]);
      if (from.equals(owner) && to.equals(owner) && tagged.equals(t)) listed.add(vector.toBase58());
    }
  }
  return [...listed].map((vector) => new PublicKey(vector));
}
