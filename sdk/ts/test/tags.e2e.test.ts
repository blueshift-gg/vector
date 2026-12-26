/**
 * Tags: a wallet's address alone finds every account listed under it, through
 * a migration, and nothing it did not sign. See `src/tag.ts`.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import { Connection, Keypair, LAMPORTS_PER_SOL, SystemProgram } from "@solana/web3.js";
import { createTagInstruction, execute, fetchTagged, fetchVectorAccount, tag, vector } from "../src/index.js";
import { MLDSA44 } from "./schemes/mldsa44.js";
import {
  RPC_URL,
  WS_URL,
  FEE_PAYER_SEED,
  NEVER_EXPIRES,
  approve,
  ed25519Key,
  mldsa44Key,
  sendTx,
  type Signer,
} from "./helpers.js";

const [A, B, C] = [0x71, 0x72, 0x74].map((seed) => ed25519Key(new Uint8Array(32).fill(seed)));
const NEXT = mldsa44Key(new Uint8Array(32).fill(0x73));

describe("tags", () => {
  let connection: Connection;
  let wallet: Keypair;
  let stranger: Keypair;

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    wallet = await Keypair.fromSeed(FEE_PAYER_SEED);
    stranger = await Keypair.generate();
    await connection.confirmTransaction(await connection.requestAirdrop(stranger.publicKey, LAMPORTS_PER_SOL));
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  /** Create `account`, paid for and listed by `payer`. */
  const create = (account: Signer, payer: Keypair) =>
    sendTx(
      connection,
      [...account.initialize(payer.publicKey), createTagInstruction(payer.publicKey, account.address)],
      [payer]
    );

  test("a wallet finds the accounts it created, at their addresses after a migration", async () => {
    await create(A, wallet);
    await create(B, wallet);
    // A migrates: its address, and its tag, stay.
    const next: Signer = { ...vector(NEXT.key, A.address), sign: NEXT.sign };
    const [migrate, ...after] = A.migrate(wallet.publicKey, next.key);
    const { instructions } = await execute({
      signers: [approve(A, (await fetchVectorAccount(connection, A.address)).nonce)],
      feePayer: wallet.publicKey,
      validUntil: NEVER_EXPIRES,
      instructions: [migrate],
      after,
    });
    await sendTx(connection, instructions, [wallet]);

    const found = await fetchTagged(connection, wallet.publicKey);
    expect(found.map(String)).toEqual([A.address, B.address].map(String));
    expect((await fetchVectorAccount(connection, A.address)).verifier.equals(MLDSA44)).toBe(true);
  });

  test("nobody but the wallet lists an account under it", async () => {
    // A stranger creates C and names the wallet's tag, without its signature.
    const forged = SystemProgram.transfer({
      fromPubkey: stranger.publicKey,
      toPubkey: stranger.publicKey,
      lamports: 0,
    });
    forged.keys.push(
      { pubkey: tag(wallet.publicKey), isSigner: false, isWritable: false },
      { pubkey: C.address, isSigner: false, isWritable: false }
    );
    await sendTx(connection, [...C.initialize(stranger.publicKey), forged], [stranger]);
    expect((await fetchTagged(connection, wallet.publicKey)).map(String)).toEqual([A.address, B.address].map(String));
    expect(await fetchTagged(connection, stranger.publicKey)).toEqual([]);

    // The wallet lists C itself, any time later.
    await sendTx(connection, [createTagInstruction(wallet.publicKey, C.address)], [wallet]);
    expect((await fetchTagged(connection, wallet.publicKey)).map(String)).toEqual(
      [A.address, B.address, C.address].map(String)
    );
  });
});
