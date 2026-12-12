/**
 * ML-DSA-44 (post-quantum) integration tests. Its 2,420-byte signature only
 * fits a V1 transaction, and its public key is expanded on chain, in the
 * one transaction that creates the account. See `helpers.ts`.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import { Connection, Keypair, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import {
  Approval,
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
import { MLDSA44, MLDSA44_IDENTITY_LEN } from "../src/schemes/mldsa44.js";
import {
  RPC_URL,
  WS_URL,
  FEE_PAYER_SEED,
  ed25519Key,
  falcon512Key,
  lamports,
  mldsa44Key,
  sendTx,
} from "./helpers.js";

// Deterministic, so the addresses are stable against a fresh validator.
const KEY = mldsa44Key(new Uint8Array(32).fill(0x44));
const OTHER = mldsa44Key(new Uint8Array(32).fill(0x47));
const FALCON = falcon512Key(new Uint8Array(48).fill(0x45));
const ED = ed25519Key(new Uint8Array(32).fill(0x46));
const IDENTITY = KEY.identity;

describe("vector-mldsa44", () => {
  let connection: Connection;
  let feePayer: Keypair;
  let currentNonce: Uint8Array;
  const vectorPda = KEY.address;
  const nonceOf = async (signer: VectorSigner) =>
    (await fetchVectorAccount(connection, signer.address)).nonce;
  const signed = (signers: Approval[], instructions: TransactionInstruction[] = []) =>
    execute({ signers, feePayer: feePayer.publicKey, instructions });

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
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
    const create = initialize(feePayer.publicKey, KEY);
    expect(create.length).toBe(3);

    const sig = await sendTx(connection, create, [feePayer]);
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
    const account = await fetchVectorAccount(connection, vectorPda);
    expect(account.verifier.equals(MLDSA44)).toBe(true);
    currentNonce = new Uint8Array(account.nonce);

    // The account is whole: the same registration again lands and changes
    // nothing, so a client need not know whether someone else sent it.
    await sendTx(connection, create, [feePayer]);
    const again = await connection.getAccountInfo(vectorPda);
    expect(again!.data).toEqual(info!.data);
    expect(again!.lamports).toBe(info!.lamports);
  });

  // The same calls over two transactions make the same account: it is no
  // one's until the last, and then its key signs.
  test("initialize over two transactions, then advance", async () => {
    const pda = OTHER.address;
    const [first, ...later] = initialize(feePayer.publicKey, OTHER);

    await sendTx(connection, [first], [feePayer]);
    const unfinished = await connection.getAccountInfo(pda);
    expect(new Uint8Array(unfinished!.data.subarray(0, 32))).toEqual(new Uint8Array(32));
    await expect(nonceOf(OTHER)).rejects.toThrow("not finished");

    await sendTx(connection, later, [feePayer]);
    const [whole, single] = await Promise.all(
      [pda, vectorPda].map((address) => connection.getAccountInfo(address))
    );
    expect(whole!.data.length).toBe(single!.data.length);
    expect(whole!.lamports).toBe(single!.lamports);

    const { instructions } = await signed([{ signer: OTHER, nonce: await nonceOf(OTHER) }]);
    const sig = await sendTx(connection, instructions, [feePayer]);
    const tx = await connection.getTransaction(sig, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 1,
    });
    console.log(`mldsa44 advance: ${tx!.meta!.computeUnitsConsumed} CUs`);
  });

  test("advance with nothing to run", async () => {
    const { instructions, nextNonce } = await signed([{ signer: KEY, nonce: currentNonce }]);
    await sendTx(connection, instructions, [feePayer]);
    expect(await nonceOf(KEY)).toEqual(nextNonce);
    currentNonce = nextNonce;
  });

  test("a signature over another nonce is refused", async () => {
    const stale = await signed([{ signer: KEY, nonce: new Uint8Array(32).fill(1) }]);
    await expect(sendTx(connection, stale.instructions, [feePayer])).rejects.toThrow();
    expect(await nonceOf(KEY)).toEqual(currentNonce);
  });

  test("Falcon-512 and ML-DSA-44 sign one transaction", async () => {
    await sendTx(connection, initialize(feePayer.publicKey, FALCON), [feePayer]);
    const { instructions, nextNonce } = await signed([
      { signer: FALCON, nonce: await nonceOf(FALCON) },
      { signer: KEY, nonce: currentNonce },
    ]);
    await sendTx(connection, instructions, [feePayer]);
    expect(await nonceOf(FALCON)).toEqual(nextNonce);
    expect(await nonceOf(KEY)).toEqual(nextNonce);
    currentNonce = nextNonce;
  });

  // Two verifier programs, one message, and one transaction that spends from
  // both accounts.
  const withEd25519 = (nonce: Uint8Array) =>
    signed(
      [
        { signer: KEY, nonce: currentNonce },
        { signer: ED, nonce },
      ],
      [
        createWithdrawInstruction(vectorPda, feePayer.publicKey, 1_000n),
        createWithdrawInstruction(ED.address, feePayer.publicKey, 2_000n),
      ]
    );

  test("ML-DSA-44 without the Ed25519 signature is refused", async () => {
    await sendTx(
      connection,
      [
        ...initialize(feePayer.publicKey, ED),
        ...[vectorPda, ED.address].map((toPubkey) =>
          SystemProgram.transfer({ fromPubkey: feePayer.publicKey, toPubkey, lamports: 5_000_000 })
        ),
      ],
      [feePayer]
    );
    const nonce = await nonceOf(ED);
    const { instructions } = await withEd25519(nonce);
    // The Ed25519 Verify, with a signature that is not the key's.
    instructions[1].data[instructions[1].data.length - 1] ^= 1;
    await expect(sendTx(connection, instructions, [feePayer])).rejects.toThrow();
    expect(await nonceOf(KEY)).toEqual(currentNonce);
    expect(await nonceOf(ED)).toEqual(nonce);
  });

  test("ML-DSA-44 and Ed25519 sign one transaction, which spends both accounts", async () => {
    const vectors = [vectorPda, ED.address];
    const [mldsa, ed] = await Promise.all(vectors.map((v) => lamports(connection, v)));
    const { instructions, nextNonce } = await withEd25519(await nonceOf(ED));
    await sendTx(connection, instructions, [feePayer]);
    // Both accounts move to the one message.
    currentNonce = nextNonce;
    expect(await nonceOf(KEY)).toEqual(nextNonce);
    expect(await nonceOf(ED)).toEqual(nextNonce);
    expect(await lamports(connection, vectors[0])).toBe(mldsa - 1_000);
    expect(await lamports(connection, vectors[1])).toBe(ed - 2_000);
  });

  // The Ed25519 account of the tests above: its key signs once more, and from
  // then on the account is the ML-DSA-44 key's, at the same address.
  test("an Ed25519 account migrates to ML-DSA-44 in one transaction", async () => {
    const key = atAddress(ED.address, mldsa44Key(new Uint8Array(32).fill(0x48)));
    const [first, ...after] = migrate(feePayer.publicKey, key);
    const { instructions } = await execute({
      signers: [{ signer: ED, nonce: await nonceOf(ED) }],
      feePayer: feePayer.publicKey,
      instructions: [first],
      after,
    });
    const sig = await sendTx(connection, instructions, [feePayer]);
    const tx = await connection.getTransaction(sig, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 1,
    });
    console.log(`ed25519 to mldsa44: ${tx!.meta!.computeUnitsConsumed} CUs`);
    const account = await fetchVectorAccount(connection, ED.address);
    expect(account.verifier.equals(MLDSA44)).toBe(true);

    const { nonce } = account;
    const old = await signed([{ signer: ED, nonce }]);
    await expect(sendTx(connection, old.instructions, [feePayer])).rejects.toThrow();
    const { instructions: advance, nextNonce } = await signed([{ signer: key, nonce }]);
    await sendTx(connection, advance, [feePayer]);
    expect(await nonceOf(key)).toEqual(nextNonce);
  });

  test("close mldsa44 vector account", async () => {
    const { instructions } = await signed(
      [{ signer: KEY, nonce: currentNonce }],
      [createCloseInstruction(vectorPda, feePayer.publicKey)]
    );
    // All the rent comes back, less the transaction's fee: read from the
    // transaction itself, as other test files spend from the same fee payer.
    const rent = await lamports(connection, vectorPda);
    const sig = await sendTx(connection, instructions, [feePayer]);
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
