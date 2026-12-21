/**
 * Tags: a wallet's secret alone finds every account the wallet gave a key,
 * through a migration, and no other. See `src/tag.ts`.
 */
import { describe, test, expect, beforeAll, afterAll } from "vitest";
import { Connection, Keypair } from "@solana/web3.js";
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

/** The wallet's secret, and its keys 0, 1 and 2. */
const SECRET = new Uint8Array(32).fill(0x7a);
const KEYS = [ed25519Key(new Uint8Array(32).fill(0x71)), ed25519Key(new Uint8Array(32).fill(0x72))];
const NEXT = mldsa44Key(new Uint8Array(32).fill(0x73));

describe("tags", () => {
  let connection: Connection;
  let feePayer: Keypair;

  beforeAll(async () => {
    connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
    feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
  });

  afterAll(() => {
    (connection as any)._rpcWebSocket?.close();
  });

  test("a wallet's secret finds every account it gave a key, through a migration", async () => {
    const payer = feePayer.publicKey;
    // Keys 0 and 1 make two accounts, each tagged in the transaction that creates it.
    for (const [index, key] of KEYS.entries()) {
      await sendTx(
        connection,
        [...key.initialize(payer), createTagInstruction(payer, tag(SECRET, index), key.address)],
        [feePayer]
      );
    }
    // The first migrates to key 2, tagged in the transaction that migrates it.
    const [first] = KEYS;
    const next: Signer = { ...vector(NEXT.key, first.address), sign: NEXT.sign };
    const [migrate, ...after] = first.migrate(payer, next.key);
    const { instructions } = await execute({
      signers: [approve(first, (await fetchVectorAccount(connection, first.address)).nonce)],
      feePayer: payer,
      validUntil: NEVER_EXPIRES,
      before: [createTagInstruction(payer, tag(SECRET, 2), first.address)],
      instructions: [migrate],
      after,
    });
    await sendTx(connection, instructions, [feePayer]);

    const found = await fetchTagged(connection, SECRET);
    expect(found.map(({ index, vector }) => [index, vector.toBase58()])).toEqual([
      [0, KEYS[0].address.toBase58()],
      [1, KEYS[1].address.toBase58()],
      [2, KEYS[0].address.toBase58()],
    ]);
    // The account says which of its keys it holds now: key 2.
    expect((await fetchVectorAccount(connection, first.address)).verifier.equals(MLDSA44)).toBe(true);
  });

  test("another secret finds none of them", async () => {
    expect(await fetchTagged(connection, new Uint8Array(32).fill(0x7b))).toEqual([]);
  });
});
