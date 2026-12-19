/**
 * XMSS against a validator: the leaf counter, and the programs' refusals.
 *
 * Signing here uses the `/hazmat` keys of `@blueshift-gg/solana-xmss`, which
 * pick the leaf by hand and record nothing: the tests choose each leaf, and never sign one twice. Real signers
 * use the packages' persistent `SigningKey` (Bun), which records a leaf as
 * used before it signs.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import { Connection, Keypair, PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { SecretKey as XmssSecretKey } from "@blueshift-gg/solana-xmss/hazmat";
import {
  createCloseInstruction,
  createWithdrawInstruction,
  execute,
  fetchVectorAccount,
  vector as account,
  type Account,
  type SignBytes,
} from "../src/index.js";
import { XmssError, parseXmssIdentity, xmss, xmssIdentity } from "./schemes/xmss.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, NEVER_EXPIRES, sendTx } from "./helpers.js";

const fill = (bytes: Uint8Array) => {
  crypto.getRandomValues(bytes);
};

/** A hazmat key's signature at one chosen leaf. */
const at =
  (key: { signAt(leaf: number, digest: Uint8Array, random: typeof fill): any }, leaf: number) =>
  (digest: Uint8Array): Uint8Array =>
    key.signAt(leaf, digest, fill).toBytes();

/** The account's identity now. */
const onChain = async (connection: Connection, pda: PublicKey): Promise<Uint8Array> =>
  (await fetchVectorAccount(connection, pda)).identity;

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
    const { instructions: all, digest } = await execute({
      signers: [{ ...vector.at(nonce, update), sign }],
      feePayer: feePayer.publicKey,
      validUntil: NEVER_EXPIRES,
      instructions,
    });
    await sendTx(connection, all, [feePayer]);
    return digest;
  };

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
    expect(parseXmssIdentity(await onChain(connection, vector))).toEqual({ publicKey: firstKey, leaf: 4 });

    // Leaf 2 is below the lowest: its verifier refuses it.
    await expect(signAt(2)).rejects.toThrow(custom(XmssError.LeafUsed));

    // Leaf 4 migrates the account to the second key, with a withdrawal.
    const digest = await signAt(4, [
      ...first_.migrate(feePayer.publicKey, xmss(secondKey)),
      createWithdrawInstruction(vector, feePayer.publicKey, 1_000n),
    ]);
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(secondKey, 0));
    expect((await fetchVectorAccount(connection, vector)).nonce).not.toEqual(digest);

    // The account is still named by the first key; the second signs now.
    await run(account(xmss(secondKey), vector), { leaf: 0 }, at(second, 0));
    expect(await onChain(connection, vector)).toEqual(xmssIdentity(secondKey, 1));
  });
});
