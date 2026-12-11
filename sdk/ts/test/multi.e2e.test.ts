/**
 * Several signers in one `advance`, of different schemes: Ed25519 over a
 * nonce account of its vector, plain secp256k1 and EIP-191, then one
 * `passthrough` that withdraws from two of them. Checks the client verifier
 * against what the program accepts. Fits a legacy transaction. See
 * `helpers.ts`.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import {
  PublicKey,
  Connection,
  Keypair,
  SystemProgram,
  TransactionInstruction,
} from "@solana/web3.js";
import {
  ED25519,
  FALCON512,
  SECP256K1,
  EIP191,
  NONCE_ACCOUNT_LEN,
  PROGRAM_ID,
  AdvanceSigner,
  advanceMessage,
  signedNonce,
  createInitializeEd25519,
  createInitializeSecp256k1,
  createInitializeEip191,
  createInitializeFalcon512,
  falcon512Identity,
  falcon512Keygen,
  signMessageFalcon512,
  createInitializeNonceInstruction,
  createAdvanceInstructions,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  ed25519Identity,
  secp256k1CompressedPubkey,
  eip191EthAddress,
  signMessageEd25519,
  signMessageSecp256k1,
  signMessageEip191,
  fetchVectorAccount,
  fetchNonceAccount,
  findVectorPda,
  verifyAdvanceTransaction,
} from "../src/index.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

// Keys of their own, so these accounts are not the other files'.
const ALICE_KEY = new Uint8Array(32).fill(0x61);
const BOB_KEY = new Uint8Array(32).fill(0x62);
const CAROL_KEY = new Uint8Array(32).fill(0x63);
const ALICE = ed25519Identity(ALICE_KEY);
const BOB = secp256k1CompressedPubkey(BOB_KEY);
const CAROL = eip191EthAddress(CAROL_KEY);
const DAVE_KP = falcon512Keygen(new Uint8Array(48).fill(0x64));
const DAVE = falcon512Identity(DAVE_KP.publicKey);

describe("vector-multi", () => {
  let connection: Connection;
  let feePayer: Keypair;
  let nonceAccount: Keypair;
  const [alicePda] = findVectorPda(ED25519, ALICE);
  const [bobPda] = findVectorPda(SECP256K1, BOB);
  const [carolPda] = findVectorPda(EIP191, CAROL);

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
    nonceAccount = await Keypair.fromSeed(new Uint8Array(32).fill(0x6e));
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  test("initialize three vectors and a nonce account", async () => {
    await sendTx(
      connection,
      [
        createInitializeEd25519(feePayer.publicKey, ALICE),
        createInitializeSecp256k1(feePayer.publicKey, BOB),
        createInitializeEip191(feePayer.publicKey, CAROL),
        ...[alicePda, bobPda].map((toPubkey) =>
          SystemProgram.transfer({ fromPubkey: feePayer.publicKey, toPubkey, lamports: 5_000_000 })
        )
      ],
      [feePayer]
    );

    const rent = await connection.getMinimumBalanceForRentExemption(NONCE_ACCOUNT_LEN);
    await sendTx(
      connection,
      [
        SystemProgram.createAccount({
          fromPubkey: feePayer.publicKey,
          newAccountPubkey: nonceAccount.publicKey,
          space: NONCE_ACCOUNT_LEN,
          lamports: rent,
          programId: PROGRAM_ID,
        }),
        createInitializeNonceInstruction(nonceAccount.publicKey, alicePda)
      ],
      [feePayer, nonceAccount]
    );
    const nonce = await fetchNonceAccount(connection, nonceAccount.publicKey);
    expect(nonce.vector.toBase58()).toBe(alicePda.toBase58());

    // A nonce account signs from the slot after the one it was created in.
    while (BigInt(await connection.getSlot("confirmed")) <= nonce.created) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  });

  test("three schemes sign one advance; one passthrough spends two vectors", async () => {
    const [alice, bob, carol] = await Promise.all([
      fetchVectorAccount(connection, ED25519, ALICE),
      fetchVectorAccount(connection, SECP256K1, BOB),
      fetchVectorAccount(connection, EIP191, CAROL),
    ]);
    const nonce = await fetchNonceAccount(connection, nonceAccount.publicKey);

    const passthrough = createPassthroughInstruction(
      [
        { scheme: ED25519, identity: ALICE },
        { scheme: SECP256K1, identity: BOB },
      ],
      [
        createWithdrawSubinstruction(ED25519, ALICE, feePayer.publicKey, 1_000n),
        createWithdrawSubinstruction(SECP256K1, BOB, feePayer.publicKey, 2_000n),
      ]
    );
    // Each with the nonce it signs over: Alice over her nonce account.
    const signers = [
      {
        scheme: ED25519,
        identity: ALICE,
        nonceAccount: nonceAccount.publicKey,
        nonce: signedNonce(nonce.nonce, alice.nonce),
      },
      { scheme: SECP256K1, identity: BOB, nonce: bob.nonce },
      { scheme: EIP191, identity: CAROL, nonce: carol.nonce },
    ];
    // The one message every key signs.
    const message = advanceMessage(signers, [], [passthrough], feePayer.publicKey);
    // Each signer's `Verify`, where its verifier checks its signature, then
    // the advance.
    const advance = createAdvanceInstructions(message, [
      { ...signers[0], signature: signMessageEd25519(ALICE_KEY, message) },
      { ...signers[1], signature: signMessageSecp256k1(BOB_KEY, message) },
      { ...signers[2], signature: signMessageEip191(CAROL_KEY, message) },
    ]);

    // The client verifier agrees with the program before anything is sent.
    const vectors = [
      { scheme: ED25519, identity: ALICE, nonce: alice.nonce },
      { scheme: SECP256K1, identity: BOB, nonce: bob.nonce },
      { scheme: EIP191, identity: CAROL, nonce: carol.nonce },
    ];
    const nonceAccounts = [
      { address: nonceAccount.publicKey, nonce: nonce.nonce, vector: alicePda },
    ];
    const transaction: TransactionInstruction[] = [...advance, passthrough];
    const verified = verifyAdvanceTransaction({
      transaction,
      vectors,
      nonceAccounts,
      feePayer: feePayer.publicKey,
    });
    expect(verified.ok).toBe(true);
    expect(verified.message).toEqual(message);

    const balance = async (address: PublicKey) =>
      Number((await connection.getAccountInfo(address))!.lamports);
    const [aliceBefore, bobBefore] = [await balance(alicePda), await balance(bobPda)];
    await sendTx(connection, [...transaction], [feePayer]);

    // Every signer moved to the message: Alice's nonce account, not her vector.
    expect((await fetchNonceAccount(connection, nonceAccount.publicKey)).nonce).toEqual(message);
    expect((await fetchVectorAccount(connection, ED25519, ALICE)).nonce).toEqual(alice.nonce);
    expect((await fetchVectorAccount(connection, SECP256K1, BOB)).nonce).toEqual(message);
    expect((await fetchVectorAccount(connection, EIP191, CAROL)).nonce).toEqual(message);
    expect(await balance(alicePda)).toBe(aliceBefore - 1_000);
    expect(await balance(bobPda)).toBe(bobBefore - 2_000);

    // Sent again, the message is another: every nonce in it moved.
    await expect(
      sendTx(connection, [...transaction], [feePayer])
    ).rejects.toThrow();
    const stale = verifyAdvanceTransaction({
      transaction,
      vectors: [
        { ...vectors[0], nonce: alice.nonce },
        { ...vectors[1], nonce: message },
        { ...vectors[2], nonce: message },
      ],
      nonceAccounts: [{ ...nonceAccounts[0], nonce: message }],
      feePayer: feePayer.publicKey,
    });
    expect(stale.signers.map((s) => s.ok)).toEqual([false, false, false]);
  });

  // A V1 transaction's compute limit is in its message, not an instruction:
  // no signer signs it, so the same signatures land under any limit that
  // covers them. Ed25519, secp256k1 and Falcon-512 take about 300K.
  test("Falcon-512 with other signers: the compute limit is not signed", async () => {
    await sendTx(connection, [createInitializeFalcon512(feePayer.publicKey, DAVE_KP.publicKey)], [feePayer]);
    const [davePda] = findVectorPda(FALCON512, DAVE);
    const [alice, bob, dave] = await Promise.all([
      fetchVectorAccount(connection, ED25519, ALICE),
      fetchVectorAccount(connection, SECP256K1, BOB),
      fetchVectorAccount(connection, FALCON512, DAVE),
    ]);
    const signers = [
      { scheme: ED25519, identity: ALICE, nonce: alice.nonce },
      { scheme: SECP256K1, identity: BOB, nonce: bob.nonce },
      { scheme: FALCON512, identity: DAVE, nonce: dave.nonce },
    ];
    const message = advanceMessage(signers, [], [], feePayer.publicKey);
    const advance = createAdvanceInstructions(message, [
      { ...signers[0], signature: signMessageEd25519(ALICE_KEY, message) },
      { ...signers[1], signature: signMessageSecp256k1(BOB_KEY, message) },
      { ...signers[2], signature: signMessageFalcon512(DAVE_KP, message) },
    ]);

    // Too little: it fails, and nothing moves.
    await expect(
      sendTx(connection, advance, [feePayer], { computeUnitLimit: 200_000 })
    ).rejects.toThrow();
    expect((await fetchVectorAccount(connection, FALCON512, DAVE)).nonce).toEqual(dave.nonce);

    // The same advance, with room: it lands.
    const signature = await sendTx(connection, advance, [feePayer], {
      computeUnitLimit: 400_000,
    });
    expect((await fetchVectorAccount(connection, FALCON512, DAVE)).nonce).toEqual(message);
    const landed = await connection.getTransaction(signature, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 1,
    });
    const units = Number(landed!.meta!.computeUnitsConsumed);
    expect(units).toBeGreaterThan(200_000);
    expect(units).toBeLessThan(400_000);
  });
});
