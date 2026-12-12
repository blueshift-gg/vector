/**
 * Winternitz and XMSS against a validator: rotation, the XMSS leaf counter,
 * and the programs' refusals.
 *
 * Signing here uses the `/hazmat` keys of `@blueshift-gg/solana-winternitz`
 * and `@blueshift-gg/solana-xmss`, which pick the leaf by hand and record
 * nothing: the tests choose each leaf, and never sign one twice. Real signers
 * use the packages' persistent `SigningKey` (Bun), which records a leaf as
 * used before it signs.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import { Connection, Keypair, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { SecretKey as WinternitzSecretKey } from "@blueshift-gg/solana-winternitz/hazmat";
import { SecretKey as XmssSecretKey } from "@blueshift-gg/solana-xmss/hazmat";
import {
  VECTOR_HEADER_LEN,
  VectorSigner,
  createCloseInstruction,
  createWithdrawInstruction,
  execute,
  fetchVectorAccount,
  initialize,
  vectorAddress,
} from "../src/index.js";
import { winternitzSigner } from "../src/schemes/winternitz.js";
import { XmssError, xmssNextKey, xmssSigner } from "../src/schemes/xmss.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

const fill = (bytes: Uint8Array) => {
  crypto.getRandomValues(bytes);
};

/** A hazmat key's signature at one chosen leaf. */
const at =
  (key: { signAt(leaf: number, digest: Uint8Array, random: typeof fill): any }, leaf: number) =>
  (digest: Uint8Array): Uint8Array =>
    key.signAt(leaf, digest, fill).toBytes();

/** What the account stores now after its header: its key. */
async function onChain(connection: Connection, pda: PublicKey): Promise<Uint8Array> {
  return Uint8Array.from((await connection.getAccountInfo(pda))!.data.subarray(VECTOR_HEADER_LEN));
}

/** A verifier's custom error code in a failed transaction's message. */
const custom = (code: XmssError) =>
  new RegExp(`custom program error: 0x${code.toString(16)}\\b|"Custom":${code}\\b`);

describe("vector-rotating", () => {
  let connection: Connection;
  let feePayer: Keypair;

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  /** Create the account of a signer, with lamports to spend. */
  const create = (signer: VectorSigner) =>
    sendTx(
      connection,
      [
        ...initialize(feePayer.publicKey, signer),
        SystemProgram.transfer({
          fromPubkey: feePayer.publicKey,
          toPubkey: vectorAddress(signer),
          lamports: 5_000_000,
        }),
      ],
      [feePayer]
    );

  /** Run `instructions` as the account of a signer, and return its nonce then. */
  const run = async (signer: VectorSigner, instructions: TransactionInstruction[] = []) => {
    const { nonce } = await fetchVectorAccount(connection, vectorAddress(signer));
    const { instructions: all, nextNonce } = await execute({
      signers: [{ signer, nonce }],
      feePayer: feePayer.publicKey,
      instructions,
    });
    await sendTx(connection, all, [feePayer]);
    return nextNonce;
  };

  test("Winternitz rotates every signature, closes, and starts over when created again", async () => {
    const keys = [0, 1, 2, 3].map(() => WinternitzSecretKey.generate(fill));
    const pub = keys.map((key) => key.verifyingKey().toBytes());
    /** The account's signer while it stores key `i`, which hands over to the next. */
    const signer = (i: number) => winternitzSigner(pub[0], pub[i + 1], at(keys[i], 0));
    const vector = vectorAddress(signer(0));
    await create(signer(0));

    // Key 0 withdraws and hands over to key 1; key 1 hands over to key 2.
    for (const [i, instructions] of [
      [createWithdrawInstruction(vector, feePayer.publicKey, 1_000n)],
      [],
    ].entries()) {
      const nextNonce = await run(signer(i), instructions);
      expect((await fetchVectorAccount(connection, vector)).nonce).toEqual(nextNonce);
      expect(await onChain(connection, vector)).toEqual(pub[i + 1]);
    }

    // Key 2's one signature: a close.
    const last = await run(signer(2), [createCloseInstruction(vector, feePayer.publicKey)]);
    expect(await connection.getAccountInfo(vector)).toBeNull();

    // Created again, it starts over at key 0, which has signed: only a
    // signer that kept its record may sign for it. Its nonce is new, so no
    // advance signed before verifies.
    await create(signer(0));
    expect(await onChain(connection, vector)).toEqual(pub[0]);
    expect((await fetchVectorAccount(connection, vector)).nonce).not.toEqual(last);
  });

  // An XMSS `Verify` is over 1,232 bytes on its own (a 1,037-byte signature
  // and a 45-byte next key): it only fits a V1 transaction.
  test("XMSS keeps its key across leaves, refuses a used one, and rotates", async () => {
    const first = XmssSecretKey.generate(fill);
    const second = XmssSecretKey.generate(fill);
    const firstKey = first.verifyingKey().toBytes();
    const secondKey = second.verifyingKey().toBytes();
    /** The account's signer at `leaf` of `key`, which leaves the account at `nextKey`. */
    const signer = (key: typeof first, leaf: number, nextKey: Uint8Array) =>
      xmssSigner(firstKey, nextKey, at(key, leaf));
    const vector = vectorAddress(signer(first, 0, firstKey));
    await create(signer(first, 0, firstKey));

    // Leaf 0 keeps the key; the counter moves to 1.
    await run(signer(first, 0, xmssNextKey(firstKey, 1)));
    expect(await onChain(connection, vector)).toEqual(xmssNextKey(firstKey, 1));

    // Leaves may be skipped: 3 signs, and 1 and 2 are spent with it.
    await run(signer(first, 3, xmssNextKey(firstKey, 4)));
    expect(await onChain(connection, vector)).toEqual(xmssNextKey(firstKey, 4));

    // Leaf 2 is below the counter: its verifier refuses it, before any
    // hashing.
    await expect(run(signer(first, 2, xmssNextKey(firstKey, 3)))).rejects.toThrow(
      custom(XmssError.LeafUsed)
    );

    // The counter moves to the leaf after the one that signed, no other.
    await expect(run(signer(first, 5, xmssNextKey(firstKey, 5)))).rejects.toThrow();

    // The last leaf cannot keep the key.
    await expect(run(signer(first, 255, xmssNextKey(firstKey, 256)))).rejects.toThrow(
      custom(XmssError.TreeExhausted)
    );

    // Leaf 4 rotates to the second key, with a withdrawal; its counter
    // starts at 0.
    const nextNonce = await run(signer(first, 4, xmssNextKey(secondKey, 0)), [
      createWithdrawInstruction(vector, feePayer.publicKey, 1_000n),
    ]);
    expect(await onChain(connection, vector)).toEqual(xmssNextKey(secondKey, 0));
    expect((await fetchVectorAccount(connection, vector)).nonce).toEqual(nextNonce);

    // The account is still named by the first key; the second signs now.
    await run(signer(second, 0, xmssNextKey(secondKey, 1)));
    expect(await onChain(connection, vector)).toEqual(xmssNextKey(secondKey, 1));
  });
});
