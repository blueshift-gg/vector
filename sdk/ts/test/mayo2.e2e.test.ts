/**
 * MAYO-2 (post-quantum) integration tests. Its 2,928-byte key only fits a
 * V1 transaction, and registering takes six. See `helpers.ts`.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import {
  PublicKey,
  Connection,
  Keypair,
  SystemProgram,
} from "@solana/web3.js";
import {
  MAYO2,
  mayo2Keygen,
  findVectorPda,
  fetchVectorAccount,
  createInitializeMayo2,
  resumeInitializeMayo2,
  createCloseSubinstruction,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  signAdvanceInstructionMayo2,
  advanceVectorDigest,
  vectorAccountLen,
} from "../src/index.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

// Deterministic, so the PDA is stable against a fresh validator.
const KP = mayo2Keygen(new Uint8Array(24).fill(0x88));
const IDENTITY = KP.publicKey;

describe("vector-mayo2", () => {
  let connection: Connection;
  let feePayer: Keypair;
  let vectorPda: PublicKey;
  let currentNonce: Uint8Array;

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
    [vectorPda] = findVectorPda(MAYO2, IDENTITY);
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  // The account (122,720 bytes) takes twelve `initialize`s in six
  // transactions: the first creates it with the key, the others grow it and
  // expand the key. Until the last lands, it signs nothing.
  test("initialize mayo2 vector account", async () => {
    const transactions = createInitializeMayo2(feePayer.publicKey, KP.publicKey);
    for (const [i, instructions] of transactions.entries()) {
      await sendTx(connection, instructions, [feePayer]);
      const info = await connection.getAccountInfo(vectorPda);
      if (i === 0) {
        currentNonce = new Uint8Array(
          (await fetchVectorAccount(connection, MAYO2, IDENTITY)).nonce
        );
      }
      if (i < transactions.length - 1) {
        expect(info!.data.length).toBeLessThan(vectorAccountLen(MAYO2));
        const early = signAdvanceInstructionMayo2(KP, currentNonce, [], [], feePayer.publicKey);
        await expect(sendTx(connection, [early], [feePayer])).rejects.toThrow();
      }
    }
    const info = await connection.getAccountInfo(vectorPda);
    expect(info!.data.length).toBe(vectorAccountLen(MAYO2));
  });

  test("advance with empty payload", async () => {
    const advance = signAdvanceInstructionMayo2(KP, currentNonce, [], [], feePayer.publicKey);
    await sendTx(connection, [advance], [feePayer]);
    currentNonce = advanceVectorDigest(MAYO2, currentNonce, IDENTITY, [], [], feePayer.publicKey);
    const account = await fetchVectorAccount(connection, MAYO2, IDENTITY);
    expect(account.nonce).toEqual(currentNonce);
  });

  test("a signature over another nonce is refused", async () => {
    const stale = signAdvanceInstructionMayo2(
      KP,
      new Uint8Array(32),
      [],
      [],
      feePayer.publicKey
    );
    await expect(sendTx(connection, [stale], [feePayer])).rejects.toThrow();
    const account = await fetchVectorAccount(connection, MAYO2, IDENTITY);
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
    const passthrough = createPassthroughInstruction(MAYO2, IDENTITY, [
      createWithdrawSubinstruction(MAYO2, IDENTITY, feePayer.publicKey, 1_000n),
    ]);
    const advance = signAdvanceInstructionMayo2(
      KP,
      currentNonce,
      [],
      [passthrough],
      feePayer.publicKey
    );
    await sendTx(connection, [advance, passthrough], [feePayer]);
    currentNonce = advanceVectorDigest(
      MAYO2,
      currentNonce,
      IDENTITY,
      [],
      [passthrough],
      feePayer.publicKey
    );
    const after = (await connection.getAccountInfo(vectorPda))!.lamports;
    expect(Number(after)).toBe(Number(before) - 1_000);
  });

  test("close mayo2 vector account via advance", async () => {
    const passthrough = createPassthroughInstruction(MAYO2, IDENTITY, [
      createCloseSubinstruction(MAYO2, IDENTITY, feePayer.publicKey),
    ]);
    const advance = signAdvanceInstructionMayo2(
      KP,
      currentNonce,
      [],
      [passthrough],
      feePayer.publicKey
    );
    await sendTx(connection, [advance, passthrough], [feePayer]);
    expect(await connection.getAccountInfo(vectorPda)).toBeNull();
  });
});

// Anyone can create or grow any account. A third party who gets in first
// pays the rent and can only move registration forward: the owner finishes
// from wherever the account is, and gets that rent on close.
describe("vector-mayo2 registration with a third party", () => {
  const owner = mayo2Keygen(new Uint8Array(24).fill(0x89));
  let connection: Connection;
  let feePayer: Keypair;
  // Its own payers: the other suites share the fee payer's balance.
  let other: Keypair;
  let payer: Keypair;
  let vectorPda: PublicKey;

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
    [vectorPda] = findVectorPda(MAYO2, owner.publicKey);
    other = await Keypair.generate();
    payer = await Keypair.generate();
    await sendTx(
      connection,
      [other, payer].map((keypair) =>
        SystemProgram.transfer({
          fromPubkey: feePayer.publicKey,
          toPubkey: keypair.publicKey,
          lamports: 2_000_000_000,
        })
      ),
      [feePayer]
    );
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  test("someone else funds, creates and part-grows it; the owner finishes", async () => {
    // Lamports at the address first, which a plain CreateAccount refuses.
    const lamports = await connection.getMinimumBalanceForRentExemption(0);
    await sendTx(
      connection,
      [SystemProgram.transfer({ fromPubkey: other.publicKey, toPubkey: vectorPda, lamports })],
      [other]
    );
    for (const instructions of createInitializeMayo2(other.publicKey, owner.publicKey).slice(0, 2)) {
      await sendTx(connection, instructions, [other]);
    }
    const partial = (await connection.getAccountInfo(vectorPda))!;
    expect(partial.data.length).toBe(4 * 10_240);
    expect(partial.lamports).toBeGreaterThanOrEqual(
      await connection.getMinimumBalanceForRentExemption(vectorAccountLen(MAYO2))
    );

    // The owner's fixed plan now fails at its first, creating, transaction.
    const plan = createInitializeMayo2(payer.publicKey, owner.publicKey);
    await expect(sendTx(connection, plan[0], [payer])).rejects.toThrow();

    // Resuming from the account's length completes it, paying only fees.
    const before = await connection.getBalance(payer.publicKey);
    const rest = resumeInitializeMayo2(payer.publicKey, owner.publicKey, partial.data.length);
    expect(rest).toHaveLength(4);
    for (const instructions of rest) {
      await sendTx(connection, instructions, [payer]);
    }
    expect(before - (await connection.getBalance(payer.publicKey))).toBeLessThan(1_000_000);
    const info = (await connection.getAccountInfo(vectorPda))!;
    expect(info.data.length).toBe(vectorAccountLen(MAYO2));
    expect(resumeInitializeMayo2(payer.publicKey, owner.publicKey, info.data.length)).toEqual([]);
    await expect(
      sendTx(connection, createInitializeMayo2(other.publicKey, owner.publicKey)[5], [other])
    ).rejects.toThrow();
  });

  test("the owner advances and closes it, taking the rent", async () => {
    const nonce = new Uint8Array(
      (await fetchVectorAccount(connection, MAYO2, owner.publicKey)).nonce
    );
    const passthrough = createPassthroughInstruction(MAYO2, owner.publicKey, [
      createCloseSubinstruction(MAYO2, owner.publicKey, payer.publicKey),
    ]);
    const advance = signAdvanceInstructionMayo2(owner, nonce, [], [passthrough], payer.publicKey);
    const before = await connection.getBalance(payer.publicKey);
    await sendTx(connection, [advance, passthrough], [payer]);
    expect(await connection.getAccountInfo(vectorPda)).toBeNull();
    expect((await connection.getBalance(payer.publicKey)) - before).toBeGreaterThan(800_000_000);
  });
});
