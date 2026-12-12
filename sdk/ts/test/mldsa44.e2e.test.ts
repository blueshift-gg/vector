/**
 * ML-DSA-44 (post-quantum) integration tests. Its 2,420-byte signature only
 * fits a V1 transaction, and its public key is expanded on chain, in the
 * one transaction that creates the account. See `helpers.ts`.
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
  findVectorPda,
  fetchVectorAccount,
  createInitializeInstructions,
  createCloseSubinstruction,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  signAdvanceInstructions,
  MAX_COMPUTE_UNIT_LIMIT,
  VECTOR_HEADER_LEN,
  advanceMessage,
  createInitializeInstruction,
  createAdvanceInstructions,
} from "../src/index.js";
import { ED25519, ed25519Identity, signMessageEd25519 } from "../src/schemes/ed25519.js";
import {
  FALCON512,
  falcon512Identity,
  falcon512Keygen,
  signMessageFalcon512,
} from "../src/schemes/falcon512.js";
import {
  MLDSA44,
  mldsa44Keygen,
  MlDsa44Keypair,
  MLDSA44_IDENTITY_LEN,
  signMessageMlDsa44,
} from "../src/schemes/mldsa44.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

// Deterministic, so the PDA is stable against a fresh validator.
const KP = mldsa44Keygen(new Uint8Array(32).fill(0x44));
const IDENTITY = KP.publicKey;
const FALCON_KP = falcon512Keygen(new Uint8Array(48).fill(0x45));
const FALCON_IDENTITY = falcon512Identity(FALCON_KP.publicKey);
const ED_KEY = new Uint8Array(32).fill(0x46);
const ED_IDENTITY = ed25519Identity(ED_KEY);

/** A signed advance of `keypair`'s account: its `Verify`, then the advance. */
const signAdvance = (
  keypair: MlDsa44Keypair,
  nonce: Uint8Array,
  pre: TransactionInstruction[],
  post: TransactionInstruction[],
  feePayer: PublicKey
) =>
  signAdvanceInstructions(
    { verifier: MLDSA44, identity: keypair.publicKey, nonce },
    (message) => signMessageMlDsa44(keypair, message),
    pre,
    post,
    feePayer
  );

describe("vector-mldsa44", () => {
  let connection: Connection;
  let feePayer: Keypair;
  let vectorPda: PublicKey;
  let currentNonce: Uint8Array;

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
    [vectorPda] = findVectorPda(MLDSA44, IDENTITY);
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  // The account is created with the public key, and the verifier adds the
  // key expanded as `initialize` asks for it, three times: one transaction.
  test("initialize mldsa44 vector account in one transaction", async () => {
    const vectorRent = Number(
      await connection.getMinimumBalanceForRentExemption(VECTOR_HEADER_LEN + MLDSA44_IDENTITY_LEN)
    );
    const initialize = createInitializeInstructions(feePayer.publicKey, MLDSA44, KP.publicKey, MLDSA44_IDENTITY_LEN);
    expect(initialize.length).toBe(3);

    const sig = await sendTx(connection, initialize, [feePayer], {
      computeUnitLimit: MAX_COMPUTE_UNIT_LIMIT,
    });
    const tx = await connection.getTransaction(sig, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 1,
    });
    console.log(`mldsa44 initialize: ${tx!.meta!.computeUnitsConsumed} CUs`);

    // The account holds its rent and no more, so the payer paid that rent
    // and the fee: other test files spend from the same fee payer, so its
    // balance is not read.
    const info = await connection.getAccountInfo(vectorPda);
    expect(info!.data.length).toBe(VECTOR_HEADER_LEN + MLDSA44_IDENTITY_LEN);
    expect(
      new Uint8Array(info!.data.subarray(VECTOR_HEADER_LEN, VECTOR_HEADER_LEN + IDENTITY.length))
    ).toEqual(IDENTITY);
    expect(Number(info!.lamports)).toBe(vectorRent);
    const account = await fetchVectorAccount(connection, MLDSA44, IDENTITY);
    expect(account.verifier.equals(MLDSA44)).toBe(true);
    currentNonce = new Uint8Array(account.nonce);

    // The account is whole: the same registration again lands and changes
    // nothing, so a client need not know whether someone else sent it.
    await sendTx(connection, initialize, [feePayer], { computeUnitLimit: MAX_COMPUTE_UNIT_LIMIT });
    const again = await connection.getAccountInfo(vectorPda);
    expect(again!.data).toEqual(info!.data);
    expect(again!.lamports).toBe(info!.lamports);
  });

  // The same calls over two transactions make the same account: it is no
  // one's until the last, and then its key signs.
  test("initialize over two transactions, then advance", async () => {
    const other = mldsa44Keygen(new Uint8Array(32).fill(0x47));
    const [pda] = findVectorPda(MLDSA44, other.publicKey);
    const [first, ...later] = createInitializeInstructions(feePayer.publicKey, MLDSA44, other.publicKey, MLDSA44_IDENTITY_LEN);
    const limits = { computeUnitLimit: MAX_COMPUTE_UNIT_LIMIT };

    await sendTx(connection, [first], [feePayer], limits);
    const unfinished = await connection.getAccountInfo(pda);
    expect(new Uint8Array(unfinished!.data.subarray(0, 32))).toEqual(new Uint8Array(32));
    await expect(
      sendTx(
        connection,
        signAdvance(other, new Uint8Array(32), [], [], feePayer.publicKey),
        [feePayer]
      )
    ).rejects.toThrow();

    await sendTx(connection, later, [feePayer], limits);
    const [whole, single] = await Promise.all(
      [pda, vectorPda].map((address) => connection.getAccountInfo(address))
    );
    expect(whole!.data.length).toBe(single!.data.length);
    expect(whole!.lamports).toBe(single!.lamports);

    const { nonce } = await fetchVectorAccount(connection, MLDSA44, other.publicKey);
    const advance = signAdvance(other, nonce, [], [], feePayer.publicKey);
    const sig = await sendTx(connection, advance, [feePayer]);
    const tx = await connection.getTransaction(sig, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 1,
    });
    console.log(`mldsa44 advance: ${tx!.meta!.computeUnitsConsumed} CUs`);
  });

  test("advance with empty payload", async () => {
    const advance = signAdvance(KP, currentNonce, [], [], feePayer.publicKey);
    await sendTx(connection, advance, [feePayer]);
    currentNonce = advanceMessage([{ verifier: MLDSA44, identity: IDENTITY, nonce: currentNonce }], [], [], feePayer.publicKey);
    const account = await fetchVectorAccount(connection, MLDSA44, IDENTITY);
    expect(account.nonce).toEqual(currentNonce);
  });

  test("a signature over another nonce is refused", async () => {
    const stale = signAdvance(
      KP,
      new Uint8Array(32),
      [],
      [],
      feePayer.publicKey
    );
    await expect(sendTx(connection, stale, [feePayer])).rejects.toThrow();
    const account = await fetchVectorAccount(connection, MLDSA44, IDENTITY);
    expect(account.nonce).toEqual(currentNonce);
  });

  test("withdraw lamports via advance", async () => {
    await sendTx(
      connection,
      [
        SystemProgram.transfer({
          fromPubkey: feePayer.publicKey,
          toPubkey: vectorPda,
          lamports: 5_000_000,
        })
      ],
      [feePayer]
    );
    const before = (await connection.getAccountInfo(vectorPda))!.lamports;
    const passthrough = createPassthroughInstruction([{ verifier: MLDSA44, identity: IDENTITY }], [
      createWithdrawSubinstruction(MLDSA44, IDENTITY, feePayer.publicKey, 1_000n),
    ]);
    const advance = signAdvance(
      KP,
      currentNonce,
      [],
      [passthrough],
      feePayer.publicKey
    );
    await sendTx(connection, [...advance, passthrough], [feePayer]);
    currentNonce = advanceMessage([{ verifier: MLDSA44, identity: IDENTITY, nonce: currentNonce }], [], [passthrough], feePayer.publicKey);
    const after = (await connection.getAccountInfo(vectorPda))!.lamports;
    expect(Number(after)).toBe(Number(before) - 1_000);
  });

  test("Falcon-512 and ML-DSA-44 sign one advance", async () => {
    await sendTx(
      connection,
      [createInitializeInstruction(feePayer.publicKey, FALCON512, FALCON_IDENTITY)],
      [feePayer]
    );
    const falcon = await fetchVectorAccount(connection, FALCON512, FALCON_IDENTITY);
    const signers = [
      { verifier: FALCON512, identity: FALCON_IDENTITY, nonce: falcon.nonce },
      { verifier: MLDSA44, identity: IDENTITY, nonce: currentNonce },
    ];
    const message = advanceMessage(signers, [], [], feePayer.publicKey);
    await sendTx(
      connection,
      createAdvanceInstructions(message, [
        { ...signers[0], signature: signMessageFalcon512(FALCON_KP, message) },
        { ...signers[1], signature: signMessageMlDsa44(KP, message) },
      ]),
      [feePayer]
    );
    expect((await fetchVectorAccount(connection, FALCON512, FALCON_IDENTITY)).nonce).toEqual(message);
    currentNonce = message;
    expect((await fetchVectorAccount(connection, MLDSA44, IDENTITY)).nonce).toEqual(currentNonce);
  });

  // Two verifier programs, one message: each Verify names it, and one
  // passthrough spends from both accounts. Returns the transaction and its
  // message, which both keys sign.
  const withEd25519 = (edNonce: Uint8Array) => {
    const signers = [
      { verifier: MLDSA44, identity: IDENTITY, nonce: currentNonce },
      { verifier: ED25519, identity: ED_IDENTITY, nonce: edNonce },
    ];
    const passthrough = createPassthroughInstruction(signers, [
      createWithdrawSubinstruction(MLDSA44, IDENTITY, feePayer.publicKey, 1_000n),
      createWithdrawSubinstruction(ED25519, ED_IDENTITY, feePayer.publicKey, 2_000n),
    ]);
    const message = advanceMessage(signers, [], [passthrough], feePayer.publicKey);
    const advance = createAdvanceInstructions(message, [
      { ...signers[0], signature: signMessageMlDsa44(KP, message) },
      { ...signers[1], signature: signMessageEd25519(ED_KEY, message) },
    ]);
    return { transaction: [...advance, passthrough], message };
  };

  test("ML-DSA-44 without the Ed25519 signature is refused", async () => {
    const [edPda] = findVectorPda(ED25519, ED_IDENTITY);
    await sendTx(
      connection,
      [
        createInitializeInstruction(feePayer.publicKey, ED25519, ED_IDENTITY),
        SystemProgram.transfer({ fromPubkey: feePayer.publicKey, toPubkey: edPda, lamports: 5_000_000 }),
      ],
      [feePayer]
    );
    const ed = await fetchVectorAccount(connection, ED25519, ED_IDENTITY);
    const { transaction } = withEd25519(ed.nonce);
    // The Ed25519 Verify, with a signature that is not the key's.
    transaction[1].data[transaction[1].data.length - 1] ^= 1;
    await expect(sendTx(connection, transaction, [feePayer])).rejects.toThrow();
    expect((await fetchVectorAccount(connection, MLDSA44, IDENTITY)).nonce).toEqual(currentNonce);
    expect((await fetchVectorAccount(connection, ED25519, ED_IDENTITY)).nonce).toEqual(ed.nonce);
  });

  test("ML-DSA-44 and Ed25519 sign one advance", async () => {
    const [edPda] = findVectorPda(ED25519, ED_IDENTITY);
    const ed = await fetchVectorAccount(connection, ED25519, ED_IDENTITY);
    const lamports = async (pda: PublicKey) => Number((await connection.getAccountInfo(pda))!.lamports);
    const [mldsaBefore, edBefore] = [await lamports(vectorPda), await lamports(edPda)];
    const { transaction, message } = withEd25519(ed.nonce);
    await sendTx(connection, transaction, [feePayer]);
    // Both accounts move to the one message.
    currentNonce = message;
    expect((await fetchVectorAccount(connection, MLDSA44, IDENTITY)).nonce).toEqual(message);
    expect((await fetchVectorAccount(connection, ED25519, ED_IDENTITY)).nonce).toEqual(message);
    expect(await lamports(vectorPda)).toBe(mldsaBefore - 1_000);
    expect(await lamports(edPda)).toBe(edBefore - 2_000);
  });

  test("close mldsa44 vector account via advance", async () => {
    const passthrough = createPassthroughInstruction([{ verifier: MLDSA44, identity: IDENTITY }], [
      createCloseSubinstruction(MLDSA44, IDENTITY, feePayer.publicKey),
    ]);
    const advance = signAdvance(
      KP,
      currentNonce,
      [],
      [passthrough],
      feePayer.publicKey
    );
    // All the rent comes back, less the transaction's fee: read from the
    // transaction itself, as other test files spend from the same fee payer.
    const rent = Number((await connection.getAccountInfo(vectorPda))!.lamports);
    const sig = await sendTx(connection, [...advance, passthrough], [feePayer]);
    expect(await connection.getAccountInfo(vectorPda)).toBeNull();
    const { meta } = (await connection.getTransaction(sig, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 1,
    }))!;
    const fee = rent - (Number(meta!.postBalances[0]) - Number(meta!.preBalances[0]));
    expect(fee).toBeGreaterThan(0);
    expect(fee).toBeLessThan(100_000);
  });
});
