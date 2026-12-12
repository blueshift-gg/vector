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
import { Connection, Keypair, PublicKey, SystemProgram } from "@solana/web3.js";
import { SecretKey as WinternitzSecretKey } from "@blueshift-gg/solana-winternitz/hazmat";
import { SecretKey as XmssSecretKey } from "@blueshift-gg/solana-xmss/hazmat";
import {
  VECTOR_HEADER_LEN,
  createInitializeInstruction,
  createCloseSubinstruction,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  fetchVectorAccount,
  findVectorPda,
  signAdvanceInstructions,
  advanceMessage,
} from "../src/index.js";
import { WINTERNITZ, signMessageWinternitz } from "../src/schemes/winternitz.js";
import {
  XMSS,
  XmssError,
  xmssIdentity,
  xmssNextKey,
  signMessageXmss,
} from "../src/schemes/xmss.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

const fill = (bytes: Uint8Array) => {
  crypto.getRandomValues(bytes);
};

/** A hazmat key as a signer at one chosen leaf. */
const at = (key: { signAt(leaf: number, message: Uint8Array, random: typeof fill): any }, leaf: number) => ({
  sign: (message: Uint8Array) => key.signAt(leaf, message, fill),
});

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

  test("Winternitz rotates every signature, closes, and starts over when created again", async () => {
    const keys = [0, 1, 2, 3].map(() => WinternitzSecretKey.generate(fill));
    const pub = keys.map((key) => key.verifyingKey().toBytes());
    const identity = pub[0];
    const [pda] = findVectorPda(WINTERNITZ, identity);
    await sendTx(
      connection,
      [
        createInitializeInstruction(feePayer.publicKey, WINTERNITZ, pub[0]),
        SystemProgram.transfer({ fromPubkey: feePayer.publicKey, toPubkey: pda, lamports: 5_000_000 })
      ],
      [feePayer]
    );

    // Key 0 withdraws and hands over to key 1; key 1 hands over to key 2.
    for (const [signer, withdraw] of [
      [0, true],
      [1, false],
    ] as const) {
      const { nonce } = await fetchVectorAccount(connection, WINTERNITZ, identity);
      const post = withdraw
        ? [
            createPassthroughInstruction([{ verifier: WINTERNITZ, identity }], [
              createWithdrawSubinstruction(WINTERNITZ, identity, feePayer.publicKey, 1_000n),
            ]),
          ]
        : [];
      const advance = signAdvanceInstructions(
        { verifier: WINTERNITZ, identity, nonce, nextKey: pub[signer + 1] },
        (message) => signMessageWinternitz(at(keys[signer], 0), message),
        [],
        post,
        feePayer.publicKey
      );
      const message = advanceMessage(
        [{ verifier: WINTERNITZ, identity, nextKey: pub[signer + 1], nonce }],
        [],
        post,
        feePayer.publicKey
      );
      await sendTx(connection, [...advance, ...post], [feePayer]);
      expect((await fetchVectorAccount(connection, WINTERNITZ, identity)).nonce).toEqual(message);
      expect(await onChain(connection, pda)).toEqual(pub[signer + 1]);
    }

    const { nonce } = await fetchVectorAccount(connection, WINTERNITZ, identity);
    // Key 2's one signature: a close.
    const close = createPassthroughInstruction([{ verifier: WINTERNITZ, identity }], [
      createCloseSubinstruction(WINTERNITZ, identity, feePayer.publicKey),
    ]);
    const advance = signAdvanceInstructions(
      { verifier: WINTERNITZ, identity, nonce, nextKey: pub[3] },
      (message) => signMessageWinternitz(at(keys[2], 0), message),
      [],
      [close],
      feePayer.publicKey
    );
    await sendTx(connection, [...advance, close], [feePayer]);
    expect(await connection.getAccountInfo(pda)).toBeNull();

    // Created again, it starts over at key 0, which has signed: only a
    // signer that kept its record may sign for it. Its nonce is new, so no
    // advance signed before verifies.
    await sendTx(connection, [createInitializeInstruction(feePayer.publicKey, WINTERNITZ, pub[0])], [feePayer]);
    expect(await onChain(connection, pda)).toEqual(identity);
    expect((await fetchVectorAccount(connection, WINTERNITZ, identity)).nonce).not.toEqual(nonce);
  });

  // An XMSS `Verify` is over 1,232 bytes on its own (a 1,037-byte signature
  // and a 45-byte next key): it only fits a V1 transaction.
  test("XMSS keeps its key across leaves, refuses a used one, and rotates", async () => {
    const first = XmssSecretKey.generate(fill);
    const second = XmssSecretKey.generate(fill);
    const firstKey = first.verifyingKey().toBytes();
    const secondKey = second.verifyingKey().toBytes();
    const identity = xmssIdentity(firstKey);
    const [pda] = findVectorPda(XMSS, identity);
    await sendTx(
      connection,
      [
        createInitializeInstruction(feePayer.publicKey, XMSS, identity),
        SystemProgram.transfer({ fromPubkey: feePayer.publicKey, toPubkey: pda, lamports: 5_000_000 })
      ],
      [feePayer]
    );

    /** Sign `leaf` of `key`, leaving the account at `nextKey`: the transaction and its message. */
    const advance = async (
      key: typeof first,
      leaf: number,
      nextKey: Uint8Array,
      post: ReturnType<typeof createPassthroughInstruction>[] = []
    ) => {
      const { nonce } = await fetchVectorAccount(connection, XMSS, identity);
      const signer = { verifier: XMSS, identity, nextKey, nonce };
      const sign = (message: Uint8Array) => signMessageXmss(at(key, leaf), message);
      const ixs = signAdvanceInstructions(signer, sign, [], post, feePayer.publicKey);
      const message = advanceMessage([signer], [], post, feePayer.publicKey);
      return { transaction: [...ixs, ...post], message };
    };

    // Leaf 0 keeps the key; the counter moves to 1.
    let a = await advance(first, 0, xmssNextKey(firstKey, 1));
    await sendTx(connection, a.transaction, [feePayer]);
    expect(await onChain(connection, pda)).toEqual(xmssNextKey(firstKey, 1));

    // Leaves may be skipped: 3 signs, and 1 and 2 are spent with it.
    a = await advance(first, 3, xmssNextKey(firstKey, 4));
    await sendTx(connection, a.transaction, [feePayer]);
    expect(await onChain(connection, pda)).toEqual(xmssNextKey(firstKey, 4));

    // Leaf 2 is below the counter: its verifier refuses it, before any
    // hashing.
    a = await advance(first, 2, xmssNextKey(firstKey, 3));
    await expect(sendTx(connection, a.transaction, [feePayer])).rejects.toThrow(custom(XmssError.LeafUsed));

    // The counter moves to the leaf after the one that signed, no other.
    a = await advance(first, 5, xmssNextKey(firstKey, 5));
    await expect(sendTx(connection, a.transaction, [feePayer])).rejects.toThrow();

    // The last leaf cannot keep the key.
    a = await advance(first, 255, xmssNextKey(firstKey, 256));
    await expect(sendTx(connection, a.transaction, [feePayer])).rejects.toThrow(
      custom(XmssError.TreeExhausted)
    );

    // Leaf 4 rotates to the second key, with a withdrawal; its counter
    // starts at 0.
    const withdraw = createPassthroughInstruction([{ verifier: XMSS, identity }], [
      createWithdrawSubinstruction(XMSS, identity, feePayer.publicKey, 1_000n),
    ]);
    a = await advance(first, 4, xmssNextKey(secondKey, 0), [withdraw]);
    await sendTx(connection, a.transaction, [feePayer]);
    expect(await onChain(connection, pda)).toEqual(xmssNextKey(secondKey, 0));
    expect((await fetchVectorAccount(connection, XMSS, identity)).nonce).toEqual(a.message);

    // The account is still named by the first key; the second signs now.
    a = await advance(second, 0, xmssNextKey(secondKey, 1));
    await sendTx(connection, a.transaction, [feePayer]);
    expect(await onChain(connection, pda)).toEqual(xmssNextKey(secondKey, 1));
  });
});
