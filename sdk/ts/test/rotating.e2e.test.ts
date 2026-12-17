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
  createCloseInstruction,
  createWithdrawInstruction,
  execute,
  fetchVectorAccount,
  vector as account,
  type Account,
  type SignBytes,
} from "../src/index.js";
import { winternitz, winternitzIdentity } from "../src/schemes/winternitz.js";
import { XmssError, xmss, xmssIdentity } from "../src/schemes/xmss.js";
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

  /** Create an account, with lamports to spend. */
  const create = (vector: Account<any>) =>
    sendTx(
      connection,
      [
        ...vector.initialize(feePayer.publicKey),
        SystemProgram.transfer({
          fromPubkey: feePayer.publicKey,
          toPubkey: vector.address,
          lamports: 5_000_000,
        }),
      ],
      [feePayer]
    );

  /** Run `instructions` as an account, signed with `update`, and return its nonce then. */
  const run = async (
    vector: Account<any>,
    update: unknown,
    sign: SignBytes,
    instructions: TransactionInstruction[] = []
  ) => {
    const { nonce } = await fetchVectorAccount(connection, vector.address);
    const { instructions: all, nextNonce } = await execute({
      signers: [{ ...vector.at(nonce, update), sign }],
      feePayer: feePayer.publicKey,
      instructions,
    });
    await sendTx(connection, all, [feePayer]);
    return nextNonce;
  };

  test("Winternitz rotates every signature, closes, and starts over when created again", async () => {
    const keys = [0, 1, 2, 3].map(() => WinternitzSecretKey.generate(fill));
    const pub = keys.map((key) => key.verifyingKey().toBytes());
    const vector = account(winternitz(pub[0])).address;
    /** The account while it stores key `i`. */
    const holding = (i: number) => account(winternitz(pub[i]), vector);
    /** Key `i` signs, and hands over to the next. */
    const run_ = (i: number, instructions: TransactionInstruction[] = []) =>
      run(holding(i), { nextKey: pub[i + 1] }, at(keys[i], 0), instructions);
    await create(holding(0));

    // Key 0 withdraws and hands over to key 1; key 1 hands over to key 2.
    for (const [i, instructions] of [
      [createWithdrawInstruction(vector, feePayer.publicKey, 1_000n)],
      [],
    ].entries()) {
      const nextNonce = await run_(i, instructions);
      expect((await fetchVectorAccount(connection, vector)).nonce).toEqual(nextNonce);
      expect(await onChain(connection, vector)).toEqual(winternitzIdentity(pub[i + 1]));
    }

    // Key 2's one signature: a close.
    const last = await run_(2, [createCloseInstruction(vector, feePayer.publicKey)]);
    expect(await connection.getAccountInfo(vector)).toBeNull();

    // Created again, it starts over at key 0, which has signed: only a
    // signer that kept its record may sign for it. Its nonce is new, so no
    // advance signed before verifies.
    await create(holding(0));
    expect(await onChain(connection, vector)).toEqual(winternitzIdentity(pub[0]));
    expect((await fetchVectorAccount(connection, vector)).nonce).not.toEqual(last);
  });

  // An XMSS `Verify` carries a 1,037-byte signature: it only fits a V1
  // transaction.
  test("XMSS keeps its key across leaves, refuses a used one, and migrates", async () => {
    const first = XmssSecretKey.generate(fill);
    const second = XmssSecretKey.generate(fill);
    const firstKey = first.verifyingKey().toBytes();
    const secondKey = second.verifyingKey().toBytes();
    const first_ = account(xmss(firstKey));
    const vector = first_.address;
    /** `leaf` of the first key signs. */
    const signAt = (leaf: number, instructions?: TransactionInstruction[]) =>
      run(first_, { leaf }, at(first, leaf), instructions);
    await create(first_);

    // Leaf 0 signs; leaf 1 is the lowest after it.
    await signAt(0);
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(firstKey, 1));

    // Leaves may be skipped: 3 signs, and 1 and 2 are spent with it.
    await signAt(3);
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(firstKey, 4));

    // Leaf 2 is below the lowest: its verifier refuses it.
    await expect(signAt(2)).rejects.toThrow(custom(XmssError.LeafUsed));

    // Leaf 4 migrates the account to the second key, with a withdrawal.
    const nextNonce = await signAt(4, [
      ...first_.migrate(feePayer.publicKey, xmss(secondKey)),
      createWithdrawInstruction(vector, feePayer.publicKey, 1_000n),
    ]);
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(secondKey, 0));
    expect((await fetchVectorAccount(connection, vector)).nonce).not.toEqual(nextNonce);

    // The account is still named by the first key; the second signs now.
    await run(account(xmss(secondKey), vector), { leaf: 0 }, at(second, 0));
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(secondKey, 1));
  });
});
