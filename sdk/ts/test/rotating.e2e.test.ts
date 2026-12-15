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
  atAddress,
  createCloseInstruction,
  createWithdrawInstruction,
  execute,
  fetchVectorAccount,
  initialize,
  migrate,
} from "../src/index.js";
import { winternitzIdentity, winternitzSigner } from "../src/schemes/winternitz.js";
import { XmssError, xmssIdentity, xmssSigner } from "../src/schemes/xmss.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

const fill = (bytes: Uint8Array) => {
  crypto.getRandomValues(bytes);
};

/** A hazmat key's signature at one chosen leaf. */
const at =
  (key: { signAt(leaf: number, digest: Uint8Array, random: typeof fill): any }, leaf: number) =>
  (digest: Uint8Array): Uint8Array =>
    key.signAt(leaf, digest, fill).toBytes();

/** What the account stores now after its header: its identity. */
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
          toPubkey: signer.address,
          lamports: 5_000_000,
        }),
      ],
      [feePayer]
    );

  /** Run `instructions` as the account of a signer, and return its nonce then. */
  const run = async (signer: VectorSigner, instructions: TransactionInstruction[] = []) => {
    const { nonce } = await fetchVectorAccount(connection, signer.address);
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
    const vector = winternitzSigner(pub[0], pub[1], at(keys[0], 0)).address;
    /** The account's signer while it stores key `i`, which hands over to the next. */
    const signer = (i: number) => atAddress(vector, winternitzSigner(pub[i], pub[i + 1], at(keys[i], 0)));
    await create(signer(0));

    // Key 0 withdraws and hands over to key 1; key 1 hands over to key 2.
    for (const [i, instructions] of [
      [createWithdrawInstruction(vector, feePayer.publicKey, 1_000n)],
      [],
    ].entries()) {
      const nextNonce = await run(signer(i), instructions);
      expect((await fetchVectorAccount(connection, vector)).nonce).toEqual(nextNonce);
      expect(await onChain(connection, vector)).toEqual(winternitzIdentity(pub[i + 1]));
    }

    // Key 2's one signature: a close.
    const last = await run(signer(2), [createCloseInstruction(vector, feePayer.publicKey)]);
    expect(await connection.getAccountInfo(vector)).toBeNull();

    // Created again, it starts over at key 0, which has signed: only a
    // signer that kept its record may sign for it. Its nonce is new, so no
    // advance signed before verifies.
    await create(signer(0));
    expect(await onChain(connection, vector)).toEqual(winternitzIdentity(pub[0]));
    expect((await fetchVectorAccount(connection, vector)).nonce).not.toEqual(last);
  });

  // An XMSS `Verify` is over 1,232 bytes on its own (the key, the lowest
  // leaf and a 1,037-byte signature): it only fits a V1 transaction.
  test("XMSS keeps its key across leaves, refuses a used one, and migrates", async () => {
    const first = XmssSecretKey.generate(fill);
    const second = XmssSecretKey.generate(fill);
    const firstKey = first.verifyingKey().toBytes();
    const secondKey = second.verifyingKey().toBytes();
    /** The account's signer at `leaf` of the first key, `lowest` the lowest that may sign. */
    const signer = (lowest: number, leaf: number) => xmssSigner(firstKey, lowest, leaf, at(first, leaf));
    const vector = signer(0, 0).address;
    await create(signer(0, 0));

    // Leaf 0 signs; leaf 1 is the lowest after it.
    await run(signer(0, 0));
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(firstKey, 1));

    // Leaves may be skipped: 3 signs, and 1 and 2 are spent with it.
    await run(signer(1, 3));
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(firstKey, 4));

    // Leaf 2 is below the lowest: its verifier refuses it.
    await expect(run(signer(4, 2))).rejects.toThrow(custom(XmssError.LeafUsed));

    // Nor does it sign by claiming the lowest leaf is still 0.
    await expect(run(signer(0, 5))).rejects.toThrow();

    // The lowest leaf moves to the one after the leaf that signed, no other.
    await expect(
      run({ ...signer(4, 5), next: xmssIdentity(firstKey, 5) })
    ).rejects.toThrow();

    // Leaf 4 migrates the account to the second key, with a withdrawal.
    const next = atAddress(vector, xmssSigner(secondKey, 0, 0, at(second, 0)));
    const nextNonce = await run(signer(4, 4), [
      ...migrate(feePayer.publicKey, next),
      createWithdrawInstruction(vector, feePayer.publicKey, 1_000n),
    ]);
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(secondKey, 0));
    expect((await fetchVectorAccount(connection, vector)).nonce).not.toEqual(nextNonce);

    // The account is still named by the first key; the second signs now.
    await run(next);
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(secondKey, 1));
  });
});
