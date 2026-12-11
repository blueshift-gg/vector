/**
 * ML-DSA-44 (post-quantum) integration tests. Its 2,420-byte signature only
 * fits a V1 transaction, and its 20,544-byte prepared key is expanded on
 * chain, in the one transaction that creates the account. See `helpers.ts`.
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
  MLDSA44_IDENTITY_LEN,
  MLDSA44_VERIFIER,
  MAX_COMPUTE_UNIT_LIMIT,
  VECTOR_HEADER_LEN,
  advanceMessage,
  createInitializeFalcon512,
  createAdvanceInstructions,
  falcon512Identity,
  falcon512Keygen,
  mldsa44Identity,
  signDigestFalcon512,
  signDigestMlDsa44,
  signerDigest,
  ED25519,
  createInitializeEd25519,
  ed25519Identity,
  signDigestEd25519,
} from "../src/index.js";
import { RPC_URL, WS_URL, FEE_PAYER_SEED, sendTx } from "./helpers.js";

// Deterministic, so the PDA is stable against a fresh validator.
const KP = mldsa44Keygen(new Uint8Array(32).fill(0x44));
const IDENTITY = mldsa44Identity(KP.publicKey);
const FALCON_KP = falcon512Keygen(new Uint8Array(48).fill(0x45));
const FALCON_IDENTITY = falcon512Identity(FALCON_KP.publicKey);
const ED_KEY = new Uint8Array(32).fill(0x46);
const ED_IDENTITY = ed25519Identity(ED_KEY);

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

  // The verifier prepares the key into a scratch account, `initialize`
  // copies it into the vector account, and the verifier closes the scratch
  // account: one transaction, which the scratch account signs too.
  test("initialize mldsa44 vector account in one transaction", async () => {
    const scratch = await Keypair.generate();
    const scratchRent = Number(await connection.getMinimumBalanceForRentExemption(MLDSA44_IDENTITY_LEN));
    const vectorRent = Number(
      await connection.getMinimumBalanceForRentExemption(VECTOR_HEADER_LEN + MLDSA44_IDENTITY_LEN)
    );
    const initialize = createInitializeMlDsa44(
      feePayer.publicKey, scratch.publicKey, scratchRent, KP.publicKey
    );
    expect(initialize.length).toBe(6);

    const sig = await sendTx(connection, initialize, [feePayer, scratch], {
      computeUnitLimit: MAX_COMPUTE_UNIT_LIMIT,
    });
    const tx = await connection.getTransaction(sig, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 1,
    });
    console.log(`mldsa44 initialize: ${tx!.meta!.computeUnitsConsumed} CUs`);

    // The scratch account is gone and the vector account holds its rent
    // and no more (below), so the payer paid that rent and the fee: other
    // test files spend from the same fee payer, so its balance is not read.
    expect(await connection.getAccountInfo(scratch.publicKey)).toBeNull();

    const info = await connection.getAccountInfo(vectorPda);
    expect(info!.data.length).toBe(VECTOR_HEADER_LEN + MLDSA44_IDENTITY_LEN);
    expect(new Uint8Array(info!.data.subarray(VECTOR_HEADER_LEN))).toEqual(IDENTITY);
    expect(Number(info!.lamports)).toBe(vectorRent);
    const account = await fetchVectorAccount(connection, MLDSA44, IDENTITY);
    expect(account.verifier.equals(MLDSA44_VERIFIER)).toBe(true);
    currentNonce = new Uint8Array(account.nonce);

    // The account is whole: it is not initialized again.
    const again = await Keypair.generate();
    await expect(
      sendTx(
        connection,
        createInitializeMlDsa44(feePayer.publicKey, again.publicKey, scratchRent, KP.publicKey),
        [feePayer, again],
        { computeUnitLimit: MAX_COMPUTE_UNIT_LIMIT }
      )
    ).rejects.toThrow();
  });

  test("advance with empty payload", async () => {
    const advance = signAdvanceInstructionsMlDsa44(KP, currentNonce, [], [], feePayer.publicKey);
    await sendTx(connection, advance, [feePayer]);
    currentNonce = advanceVectorDigest({ scheme: MLDSA44, identity: IDENTITY }, currentNonce, [], [], feePayer.publicKey).digest;
    const account = await fetchVectorAccount(connection, MLDSA44, IDENTITY);
    expect(account.nonce).toEqual(currentNonce);
  });

  test("a signature over another nonce is refused", async () => {
    const stale = signAdvanceInstructionsMlDsa44(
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
    const passthrough = createPassthroughInstruction([{ scheme: MLDSA44, identity: IDENTITY }], [
      createWithdrawSubinstruction(MLDSA44, IDENTITY, feePayer.publicKey, 1_000n),
    ]);
    const advance = signAdvanceInstructionsMlDsa44(
      KP,
      currentNonce,
      [],
      [passthrough],
      feePayer.publicKey
    );
    await sendTx(connection, [...advance, passthrough], [feePayer]);
    currentNonce = advanceVectorDigest({ scheme: MLDSA44, identity: IDENTITY }, currentNonce, [], [passthrough], feePayer.publicKey).digest;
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
      { scheme: MLDSA44, identity: IDENTITY },
    ];
    const message = advanceMessage(signers, [], [], feePayer.publicKey);
    const digests = [
      signerDigest(message, falcon.nonce, falconPda),
      signerDigest(message, currentNonce, vectorPda),
    ];
    await sendTx(
      connection,
      createAdvanceInstructions(message, [
        { ...signers[0], signature: signDigestFalcon512(FALCON_KP, digests[0]) },
        { ...signers[1], signature: signDigestMlDsa44(KP, digests[1]) },
      ]),
      [feePayer]
    );
    expect((await fetchVectorAccount(connection, FALCON512, FALCON_IDENTITY)).nonce).toEqual(digests[0]);
    currentNonce = digests[1];
    expect((await fetchVectorAccount(connection, MLDSA44, IDENTITY)).nonce).toEqual(currentNonce);
  });

  // Two verifier programs, one message: each Verify names it, and one
  // passthrough spends from both accounts. Returns the transaction and the
  // two digests, ML-DSA-44's first.
  const withEd25519 = (edNonce: Uint8Array) => {
    const signers = [
      { scheme: MLDSA44, identity: IDENTITY },
      { scheme: ED25519, identity: ED_IDENTITY },
    ];
    const passthrough = createPassthroughInstruction(signers, [
      createWithdrawSubinstruction(MLDSA44, IDENTITY, feePayer.publicKey, 1_000n),
      createWithdrawSubinstruction(ED25519, ED_IDENTITY, feePayer.publicKey, 2_000n),
    ]);
    const message = advanceMessage(signers, [], [passthrough], feePayer.publicKey);
    const digests = [
      signerDigest(message, currentNonce, vectorPda),
      signerDigest(message, edNonce, findVectorPda(ED25519, ED_IDENTITY)[0]),
    ];
    const advance = createAdvanceInstructions(message, [
      { ...signers[0], signature: signDigestMlDsa44(KP, digests[0]) },
      { ...signers[1], signature: signDigestEd25519(ED_KEY, digests[1]) },
    ]);
    return { transaction: [...advance, passthrough], digests };
  };

  test("ML-DSA-44 without the Ed25519 signature is refused", async () => {
    const [edPda] = findVectorPda(ED25519, ED_IDENTITY);
    await sendTx(
      connection,
      [
        createInitializeEd25519(feePayer.publicKey, ED_IDENTITY),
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
    const { transaction, digests } = withEd25519(ed.nonce);
    await sendTx(connection, transaction, [feePayer]);
    currentNonce = digests[0];
    expect((await fetchVectorAccount(connection, MLDSA44, IDENTITY)).nonce).toEqual(digests[0]);
    expect((await fetchVectorAccount(connection, ED25519, ED_IDENTITY)).nonce).toEqual(digests[1]);
    expect(await lamports(vectorPda)).toBe(mldsaBefore - 1_000);
    expect(await lamports(edPda)).toBe(edBefore - 2_000);
  });

  test("close mldsa44 vector account via advance", async () => {
    const passthrough = createPassthroughInstruction([{ scheme: MLDSA44, identity: IDENTITY }], [
      createCloseSubinstruction(MLDSA44, IDENTITY, feePayer.publicKey),
    ]);
    const advance = signAdvanceInstructionsMlDsa44(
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
