/**
 * ML-DSA-44 (post-quantum) integration tests. Its 1,312-byte key and
 * 2,420-byte signature only fit a V1 transaction. The key is prepared once
 * into a key account, which every advance names. See `helpers.ts`.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import {
  PublicKey,
  Connection,
  Keypair,
  SystemProgram,
} from "@solana/web3.js";
import {
  MLDSA44,
  mldsa44Keygen,
  findVectorPda,
  fetchVectorAccount,
  createInitializeMlDsa44,
  createCloseSubinstruction,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  signAdvanceInstructionsMlDsa44,
  advanceVectorDigest,
  FALCON512,
  MLDSA44_PREPARED_LEN,
  MLDSA44_VERIFIER,
  VECTOR_HEADER_LEN,
  advanceMessage,
  createInitializeFalcon512,
  createMultiAdvanceInstructions,
  createPrepareMlDsa44,
  falcon512Identity,
  falcon512Keygen,
  mldsa44Identity,
  signDigestFalcon512,
  signDigestMlDsa44,
  signerDigest,
} from "../src/index.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

// Deterministic, so the PDA is stable against a fresh validator.
const KP = mldsa44Keygen(new Uint8Array(32).fill(0x44));
const IDENTITY = mldsa44Identity(KP.publicKey);
const FALCON_KP = falcon512Keygen(new Uint8Array(48).fill(0x45));
const FALCON_IDENTITY = falcon512Identity(FALCON_KP.publicKey);

describe("vector-mldsa44", () => {
  let connection: Connection;
  let feePayer: Keypair;
  let vectorPda: PublicKey;
  let keyAccount: Keypair;
  let currentNonce: Uint8Array;

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
    [vectorPda] = findVectorPda(MLDSA44, IDENTITY);
    keyAccount = await Keypair.fromSeed(new Uint8Array(32).fill(0x4b));
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  // The vector account stores the hash of the key; the key account, owned
  // by the verifier, the key prepared.
  test("initialize mldsa44 vector account and prepare its key", async () => {
    await sendTx(connection, [createInitializeMlDsa44(feePayer.publicKey, KP.publicKey)], [feePayer]);
    const info = await connection.getAccountInfo(vectorPda);
    expect(info!.data.length).toBe(VECTOR_HEADER_LEN + 64);
    const account = await fetchVectorAccount(connection, MLDSA44, IDENTITY);
    expect(account.verifier.equals(MLDSA44_VERIFIER)).toBe(true);
    currentNonce = new Uint8Array(account.nonce);

    const rent = await connection.getMinimumBalanceForRentExemption(MLDSA44_PREPARED_LEN);
    await sendTx(
      connection,
      createPrepareMlDsa44(feePayer.publicKey, keyAccount.publicKey, Number(rent), KP.publicKey),
      [feePayer, keyAccount]
    );
    const key = await connection.getAccountInfo(keyAccount.publicKey);
    expect(key!.owner.equals(MLDSA44_VERIFIER)).toBe(true);
    expect(key!.data.length).toBe(MLDSA44_PREPARED_LEN);
  });

  test("advance with empty payload", async () => {
    const advance = signAdvanceInstructionsMlDsa44(KP, keyAccount.publicKey, currentNonce, [], [], feePayer.publicKey);
    await sendTx(connection, advance, [feePayer]);
    currentNonce = advanceVectorDigest(MLDSA44, currentNonce, IDENTITY, [], [], feePayer.publicKey);
    const account = await fetchVectorAccount(connection, MLDSA44, IDENTITY);
    expect(account.nonce).toEqual(currentNonce);
  });

  test("a signature over another nonce is refused", async () => {
    const stale = signAdvanceInstructionsMlDsa44(
      KP, keyAccount.publicKey,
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
    const passthrough = createPassthroughInstruction(MLDSA44, IDENTITY, [
      createWithdrawSubinstruction(MLDSA44, IDENTITY, feePayer.publicKey, 1_000n),
    ]);
    const advance = signAdvanceInstructionsMlDsa44(
      KP, keyAccount.publicKey,
      currentNonce,
      [],
      [passthrough],
      feePayer.publicKey
    );
    await sendTx(connection, [...advance, passthrough], [feePayer]);
    currentNonce = advanceVectorDigest(
      MLDSA44,
      currentNonce,
      IDENTITY,
      [],
      [passthrough],
      feePayer.publicKey
    );
    const after = (await connection.getAccountInfo(vectorPda))!.lamports;
    expect(Number(after)).toBe(Number(before) - 1_000);
  });

  test("Falcon-512 and ML-DSA-44 sign one advance", async () => {
    await sendTx(
      connection,
      [createInitializeFalcon512(feePayer.publicKey, FALCON_KP.publicKey)],
      [feePayer]
    );
    const [falconPda] = findVectorPda(FALCON512, FALCON_IDENTITY);
    const falcon = await fetchVectorAccount(connection, FALCON512, FALCON_IDENTITY);
    const signers = [
      { scheme: FALCON512, identity: FALCON_IDENTITY },
      { scheme: MLDSA44, identity: IDENTITY, verifyAccounts: [keyAccount.publicKey] },
    ];
    const message = advanceMessage(signers, [], [], feePayer.publicKey);
    const digests = [
      signerDigest(message, falcon.nonce, falconPda),
      signerDigest(message, currentNonce, vectorPda),
    ];
    await sendTx(
      connection,
      createMultiAdvanceInstructions([
        { ...signers[0], digest: digests[0], signature: signDigestFalcon512(FALCON_KP, digests[0]) },
        { ...signers[1], digest: digests[1], signature: signDigestMlDsa44(KP, digests[1]) },
      ]),
      [feePayer]
    );
    expect((await fetchVectorAccount(connection, FALCON512, FALCON_IDENTITY)).nonce).toEqual(digests[0]);
    currentNonce = digests[1];
    expect((await fetchVectorAccount(connection, MLDSA44, IDENTITY)).nonce).toEqual(currentNonce);
  });

  test("close mldsa44 vector account via advance", async () => {
    const passthrough = createPassthroughInstruction(MLDSA44, IDENTITY, [
      createCloseSubinstruction(MLDSA44, IDENTITY, feePayer.publicKey),
    ]);
    const advance = signAdvanceInstructionsMlDsa44(
      KP, keyAccount.publicKey,
      currentNonce,
      [],
      [passthrough],
      feePayer.publicKey
    );
    await sendTx(connection, [...advance, passthrough], [feePayer]);
    expect(await connection.getAccountInfo(vectorPda)).toBeNull();
  });
});
