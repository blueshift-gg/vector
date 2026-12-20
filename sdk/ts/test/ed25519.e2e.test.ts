/**
 * Ed25519 integration tests: the tests every scheme shares (`helpers.ts`),
 * and what the Vector program does for any scheme: the system account, and
 * the expiry.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import { Connection, Keypair, SystemProgram } from "@solana/web3.js";
import {
  VectorError,
  createWithdrawInstruction,
  execute,
  fetchVectorAccount,
  defaultValidUntil,
} from "../src/index.js";
import {
  RPC_URL,
  WS_URL,
  FEE_PAYER_SEED,
  approve,
  describeScheme,
  ed25519Key,
  lamports,
  sendTx,
} from "./helpers.js";

describeScheme("ed25519", ed25519Key(new Uint8Array(32).fill(0x01)));

describe("vector program", () => {
  const signer = ed25519Key(new Uint8Array(32).fill(0x02));
  const [vector, system] = [signer.address, signer.systemAddress];
  let connection: Connection;
  let feePayer: Keypair;

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
    const fund = (toPubkey: typeof vector) =>
      SystemProgram.transfer({ fromPubkey: feePayer.publicKey, toPubkey, lamports: 5_000_000 });
    await sendTx(
      connection,
      [...signer.initialize(feePayer.publicKey), fund(vector), fund(system)],
      [feePayer]
    );
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  test("an account acts by both its addresses in one transaction", async () => {
    const receiver = (await Keypair.generate()).publicKey;
    const before = await lamports(connection, vector);
    // What execute is not given, read from the chain: the nonce, and the slot it expires after.
    const { nonce } = await fetchVectorAccount(connection, vector);
    const validUntil = await defaultValidUntil(connection);
    const { instructions } = await execute({
      signers: [approve(signer, nonce)],
      feePayer: feePayer.publicKey,
      validUntil,
      instructions: [
        SystemProgram.transfer({ fromPubkey: system, toPubkey: receiver, lamports: 2_000_000 }),
        createWithdrawInstruction(vector, receiver, 1_000n),
      ],
    });
    await sendTx(connection, instructions, [feePayer]);

    expect(await lamports(connection, system)).toBe(3_000_000);
    expect(await lamports(connection, vector)).toBe(before - 1_000);
    expect(await lamports(connection, receiver)).toBe(2_001_000);
  });

  test("a signature lands through its validUntil slot, and is refused past it", async () => {
    const slot = BigInt(await connection.getSlot());
    const { nonce } = await fetchVectorAccount(connection, vector);
    const until = (validUntil: bigint) =>
      execute({
        signers: [approve(signer, nonce)],
        feePayer: feePayer.publicKey,
        instructions: [createWithdrawInstruction(vector, feePayer.publicKey, 1n)],
        validUntil,
      });

    const expired = await until(slot - 1n);
    await expect(sendTx(connection, expired.instructions, [feePayer])).rejects.toThrow(
      new RegExp(`custom program error: 0x${VectorError.Expired.toString(16)}`)
    );

    const live = await until(slot + 1000n);
    await sendTx(connection, live.instructions, [feePayer]);
    expect((await fetchVectorAccount(connection, vector)).nonce).toEqual(live.digest);
  });
});
