/**
 * Several signers in one `advance`, of different schemes: Ed25519 over a
 * nonce account of its vector, plain secp256k1 and EIP-191, then one
 * `passthrough` that withdraws from two of them, and the nonce account
 * closed. Fits a legacy transaction. See `helpers.ts`.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import {
  PublicKey,
  Connection,
  Keypair,
  SystemProgram,
} from "@solana/web3.js";
import {
  NONCE_ACCOUNT_LEN,
  PROGRAM_ID,
  createCloseNonceInstruction,
  createInitializeNonceInstruction,
  createWithdrawInstruction,
  execute,
  fetchNonceAccount,
  fetchVectorAccount,
  initialize,
} from "../src/index.js";
import {
  RPC_URL,
  WS_URL,
  FEE_PAYER_SEED,
  ed25519Key,
  ethereumKey,
  falcon512Key,
  lamports,
  secp256k1Key,
  sendTx,
} from "./helpers.js";

// Keys of their own, so these accounts are not the other files'.
const ALICE = ed25519Key(new Uint8Array(32).fill(0x61));
const BOB = secp256k1Key(new Uint8Array(32).fill(0x62));
const CAROL = ethereumKey(new Uint8Array(32).fill(0x63));
const DAVE = falcon512Key(new Uint8Array(48).fill(0x64));

describe("vector-multi", () => {
  let connection: Connection;
  let feePayer: Keypair;
  let nonceAccount: Keypair;
  const [alice, bob, carol, dave] = [ALICE, BOB, CAROL, DAVE].map((signer) => signer.address);
  const nonceOf = async (vector: PublicKey) => (await fetchVectorAccount(connection, vector)).nonce;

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
        ...[ALICE, BOB, CAROL].flatMap((signer) => initialize(feePayer.publicKey, signer)),
        ...[alice, bob].map((toPubkey) =>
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
        createInitializeNonceInstruction(nonceAccount.publicKey, alice)
      ],
      [feePayer, nonceAccount]
    );
    const nonce = await fetchNonceAccount(connection, nonceAccount.publicKey);
    expect(nonce.vector.toBase58()).toBe(alice.toBase58());

    // A nonce account signs from the slot after the one it was created in.
    while (BigInt(await connection.getSlot("confirmed")) <= nonce.created) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  });

  test("three schemes sign one transaction, which spends two accounts", async () => {
    const before = await Promise.all([alice, bob, carol].map(nonceOf));
    const { nonce } = await fetchNonceAccount(connection, nonceAccount.publicKey);
    const spend = await execute({
      // Alice over her nonce account.
      signers: [
        {
          signer: ALICE,
          nonce: before[0],
          nonceAccount: { address: nonceAccount.publicKey, nonce },
        },
        { signer: BOB, nonce: before[1] },
        { signer: CAROL, nonce: before[2] },
      ],
      feePayer: feePayer.publicKey,
      instructions: [
        createWithdrawInstruction(alice, feePayer.publicKey, 1_000n),
        createWithdrawInstruction(bob, feePayer.publicKey, 2_000n),
      ],
    });

    const balances = await Promise.all([alice, bob].map((v) => lamports(connection, v)));
    await sendTx(connection, spend.instructions, [feePayer]);

    // Every signer moved to the message: Alice's nonce account, not her vector.
    expect((await fetchNonceAccount(connection, nonceAccount.publicKey)).nonce).toEqual(spend.nextNonce);
    expect(await nonceOf(alice)).toEqual(before[0]);
    expect(await nonceOf(bob)).toEqual(spend.nextNonce);
    expect(await nonceOf(carol)).toEqual(spend.nextNonce);
    expect(await lamports(connection, alice)).toBe(balances[0] - 1_000);
    expect(await lamports(connection, bob)).toBe(balances[1] - 2_000);

    // Sent again, the message is another: every nonce in it moved.
    await expect(sendTx(connection, spend.instructions, [feePayer])).rejects.toThrow();
  });

  test("the vector closes its nonce account", async () => {
    const { instructions } = await execute({
      signers: [{ signer: ALICE, nonce: await nonceOf(alice) }],
      feePayer: feePayer.publicKey,
      instructions: [
        createCloseNonceInstruction(alice, nonceAccount.publicKey, feePayer.publicKey),
      ],
    });
    await sendTx(connection, instructions, [feePayer]);
    expect(await connection.getAccountInfo(nonceAccount.publicKey)).toBeNull();
    expect(await connection.getAccountInfo(alice)).not.toBeNull();
  });

  // A V1 transaction's compute limit is in its message, not an instruction:
  // no signer signs it, so the same signatures land under any limit that
  // covers them. Ed25519, secp256k1 and Falcon-512 take about 300K.
  test("Falcon-512 with other signers: the compute limit is not signed", async () => {
    // A limit that is undefined is the default, not none: this would load no account.
    await sendTx(connection, initialize(feePayer.publicKey, DAVE), [feePayer], {
      computeUnitLimit: undefined,
      loadedAccountsDataSizeLimit: undefined,
    });
    const before = await nonceOf(dave);
    const { instructions, nextNonce } = await execute({
      signers: [
        { signer: ALICE, nonce: await nonceOf(alice) },
        { signer: BOB, nonce: await nonceOf(bob) },
        { signer: DAVE, nonce: before },
      ],
      feePayer: feePayer.publicKey,
      instructions: [],
    });

    // Too little: it fails, and nothing moves.
    await expect(
      sendTx(connection, instructions, [feePayer], { computeUnitLimit: 200_000 })
    ).rejects.toThrow();
    expect(await nonceOf(dave)).toEqual(before);

    // The same signatures, with room: they land.
    const signature = await sendTx(connection, instructions, [feePayer], {
      computeUnitLimit: 400_000,
    });
    expect(await nonceOf(dave)).toEqual(nextNonce);
    const landed = await connection.getTransaction(signature, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 1,
    });
    const units = Number(landed!.meta!.computeUnitsConsumed);
    expect(units).toBeGreaterThan(200_000);
    expect(units).toBeLessThan(400_000);
  });
});
