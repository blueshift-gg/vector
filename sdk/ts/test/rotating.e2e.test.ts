/**
 * Winternitz and XMSS against a validator: rotation, the XMSS leaf counter,
 * and the program's refusals. Each digest is checked with the offline
 * verifier before it is sent.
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
  WINTERNITZ,
  XMSS,
  VECTOR_HEADER_LEN,
  XmssError,
  createInitializeWinternitz,
  createInitializeXmss,
  createCloseSubinstruction,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  fetchVectorAccount,
  createVerifyInstructions,
  findVectorPda,
  winternitzIdentity,
  xmssIdentity,
  xmssNextKey,
  signAdvanceInstructionWinternitz,
  signAdvanceInstructionXmss,
  verifyAdvanceSignature,
  RejectedError,
} from "../src/index.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

const fill = (bytes: Uint8Array) => {
  crypto.getRandomValues(bytes);
};

/** A hazmat key as a signer at one chosen leaf. */
const at = (key: { signAt(leaf: number, message: Uint8Array, random: typeof fill): any }, leaf: number) => ({
  sign: (message: Uint8Array) => key.signAt(leaf, message, fill),
});

/** What the account holds now after its header: its verifier, lengths and key. */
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
    const identity = winternitzIdentity(pub[0]);
    const [pda] = findVectorPda(WINTERNITZ, identity);
    // The account's `Verify`, which goes right before each advance.
    const verify = createVerifyInstructions([{ scheme: WINTERNITZ, identity }], 0);
    await sendTx(
      connection,
      [
        createInitializeWinternitz(feePayer.publicKey, pub[0]),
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
            createPassthroughInstruction(WINTERNITZ, identity, [
              createWithdrawSubinstruction(WINTERNITZ, identity, feePayer.publicKey, 1_000n),
            ]),
          ]
        : [];
      const advance = signAdvanceInstructionWinternitz(
        at(keys[signer], 0),
        identity,
        nonce,
        pub[signer + 1],
        [],
        post,
        feePayer.publicKey
      );
      const signature = advance.data.subarray(1 + 8 + WINTERNITZ.nextKeyLen);
      const digest = verifyAdvanceSignature(
        { scheme: WINTERNITZ, identity, nextKey: pub[signer + 1], current: await onChain(connection, pda) },
        nonce,
        [],
        post,
        signature,
        feePayer.publicKey
      );
      await sendTx(connection, [...verify, advance, ...post], [feePayer]);
      expect((await fetchVectorAccount(connection, WINTERNITZ, identity)).nonce).toEqual(digest);
      expect(await onChain(connection, pda)).toEqual(winternitzIdentity(pub[signer + 1]));
    }

    const { nonce } = await fetchVectorAccount(connection, WINTERNITZ, identity);
    // Key 2's one signature: a close.
    const close = createPassthroughInstruction(WINTERNITZ, identity, [
      createCloseSubinstruction(WINTERNITZ, identity, feePayer.publicKey),
    ]);
    const advance = signAdvanceInstructionWinternitz(
      at(keys[2], 0),
      identity,
      nonce,
      pub[3],
      [],
      [close],
      feePayer.publicKey
    );
    await sendTx(connection, [...verify, advance, close], [feePayer]);
    expect(await connection.getAccountInfo(pda)).toBeNull();

    // Created again, it starts over at key 0, which has signed: only a
    // signer that kept its record may sign for it. Its nonce is new, so no
    // advance signed before verifies.
    await sendTx(connection, [createInitializeWinternitz(feePayer.publicKey, pub[0])], [feePayer]);
    expect(await onChain(connection, pda)).toEqual(identity);
    expect((await fetchVectorAccount(connection, WINTERNITZ, identity)).nonce).not.toEqual(nonce);
  });

  // An XMSS advance is over 1,232 bytes on its own (a 1,037-byte signature
  // and a 45-byte next key): it only fits a V1 transaction.
  test("XMSS keeps its key across leaves, refuses a used one, and rotates", async () => {
    const first = XmssSecretKey.generate(fill);
    const second = XmssSecretKey.generate(fill);
    const firstKey = first.verifyingKey().toBytes();
    const secondKey = second.verifyingKey().toBytes();
    const identity = xmssIdentity(firstKey);
    const [pda] = findVectorPda(XMSS, identity);
    // The account's `Verify`, which goes right before each advance.
    const verify = createVerifyInstructions([{ scheme: XMSS, identity }], 0);
    /** What the account holds with `key` at `nextLeaf`. */
    const stored = (key: Uint8Array, nextLeaf: number) =>
      Uint8Array.of(...identity.subarray(0, 36), ...xmssNextKey(key, nextLeaf));
    await sendTx(
      connection,
      [
        createInitializeXmss(feePayer.publicKey, firstKey),
        SystemProgram.transfer({ fromPubkey: feePayer.publicKey, toPubkey: pda, lamports: 5_000_000 })
      ],
      [feePayer]
    );

    /** Sign `leaf` of `key`, leaving the account at `nextKey`, and check it offline. */
    const advance = async (
      key: typeof first,
      leaf: number,
      nextKey: Uint8Array,
      post: ReturnType<typeof createPassthroughInstruction>[] = []
    ) => {
      const { nonce } = await fetchVectorAccount(connection, XMSS, identity);
      const ix = signAdvanceInstructionXmss(at(key, leaf), identity, nonce, nextKey, [], post, feePayer.publicKey);
      const current = await onChain(connection, pda);
      const check = () =>
        verifyAdvanceSignature(
          { scheme: XMSS, identity, nextKey, current },
          nonce,
          [],
          post,
          ix.data.subarray(1 + 8 + XMSS.nextKeyLen),
          feePayer.publicKey
        );
      return { transaction: [...verify, ix, ...post], check };
    };

    // Leaf 0 keeps the key; the counter moves to 1.
    let a = await advance(first, 0, xmssNextKey(firstKey, 1));
    a.check();
    await sendTx(connection, a.transaction, [feePayer]);
    expect(await onChain(connection, pda)).toEqual(stored(firstKey, 1));

    // Leaves may be skipped: 3 signs, and 1 and 2 are spent with it.
    a = await advance(first, 3, xmssNextKey(firstKey, 4));
    a.check();
    await sendTx(connection, a.transaction, [feePayer]);
    expect(await onChain(connection, pda)).toEqual(stored(firstKey, 4));

    // Leaf 2 is below the counter: the offline verifier and the program's
    // verifier both refuse it, before any hashing.
    a = await advance(first, 2, xmssNextKey(firstKey, 3));
    expect(a.check).toThrow(RejectedError);
    await expect(sendTx(connection, a.transaction, [feePayer])).rejects.toThrow(custom(XmssError.LeafUsed));

    // The counter moves to the leaf after the one that signed, no other.
    a = await advance(first, 5, xmssNextKey(firstKey, 5));
    expect(a.check).toThrow();
    await expect(sendTx(connection, a.transaction, [feePayer])).rejects.toThrow();

    // The last leaf cannot keep the key.
    a = await advance(first, 255, xmssNextKey(firstKey, 256));
    expect(a.check).toThrow(RejectedError);
    await expect(sendTx(connection, a.transaction, [feePayer])).rejects.toThrow(
      custom(XmssError.TreeExhausted)
    );

    // Leaf 4 rotates to the second key, with a withdrawal; its counter
    // starts at 0.
    const withdraw = createPassthroughInstruction(XMSS, identity, [
      createWithdrawSubinstruction(XMSS, identity, feePayer.publicKey, 1_000n),
    ]);
    a = await advance(first, 4, xmssNextKey(secondKey, 0), [withdraw]);
    const digest = a.check();
    await sendTx(connection, a.transaction, [feePayer]);
    expect(await onChain(connection, pda)).toEqual(stored(secondKey, 0));
    expect((await fetchVectorAccount(connection, XMSS, identity)).nonce).toEqual(digest);

    // The account is still named by the first key; the second signs now.
    a = await advance(second, 0, xmssNextKey(secondKey, 1));
    a.check();
    await sendTx(connection, a.transaction, [feePayer]);
    expect(await onChain(connection, pda)).toEqual(stored(secondKey, 1));
  });
});
