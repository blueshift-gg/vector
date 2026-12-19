/**
 * Shared scaffolding for the integration test files, one per scheme.
 *
 * Importing this module also applies the `PublicKey` shims that
 * `@solana/spl-token@0.4` (v1-API) expects and `@solana/web3.js@3` may not
 * provide: `toBuffer()` and a sync `findProgramAddressSync(...)`. They
 * install only if missing; subsequent imports are no-ops. Needs a validator:
 * `bun run validator`.
 */
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { falcon512 } from "@noble/post-quantum/falcon.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import {
  PublicKey,
  Connection,
  Keypair,
  SystemProgram,
  TransactionInstruction,
} from "@solana/web3.js";
import {
  AuthorityType,
  createAssociatedTokenAccountInstruction,
  createMintToInstruction,
  createSetAuthorityInstruction,
  getAccount,
  getAssociatedTokenAddressSync,
  getMint,
  createInitializeMint2Instruction,
  MINT_SIZE,
  TOKEN_PROGRAM_ID,
} from "@solana/spl-token";

import {
  V1Limits,
  createCloseInstruction,
  createV1Transaction,
  createWithdrawInstruction,
  execute,
  fetchVectorAccount,
  vector as account,
  type Account,
  type SignBytes,
  type SigningApproval,
} from "../src/index.js";
import { findSystemPda, findVectorPda } from "../src/address.js";
import { ed25519 as ed25519Public } from "./schemes/ed25519.js";
import { eip191 } from "./schemes/eip191.js";
import { falcon512 as falcon512Public } from "./schemes/falcon512.js";
import { mldsa44 } from "./schemes/mldsa44.js";
import { secp256k1 as secp256k1Public } from "./schemes/secp256k1.js";

// ── PublicKey shims (spl-token@0.4 expects v1 API) ─────────────────────

if (!(PublicKey.prototype as any).toBuffer) {
  (PublicKey.prototype as any).toBuffer = function () {
    return Buffer.from(this.toBytes());
  };
}
if (!(PublicKey as any).findProgramAddressSync) {
  const { createHash } = await import("crypto");
  const { ed25519 } = await import("@noble/curves/ed25519.js");
  const PDA_MARKER = new TextEncoder().encode("ProgramDerivedAddress");
  const sha256 = (data: Uint8Array): Uint8Array =>
    new Uint8Array(createHash("sha256").update(data).digest());
  const isOnCurve = (p: Uint8Array): boolean => {
    try {
      (ed25519 as any).Point.fromBytes(p);
      return true;
    } catch {
      return false;
    }
  };
  (PublicKey as any).findProgramAddressSync = (
    seeds: Uint8Array[],
    programId: PublicKey
  ): [PublicKey, number] => {
    const programBytes = programId.toBytes();
    const totalLen =
      seeds.reduce((n, s) => n + s.length, 0) + 1 + programBytes.length + PDA_MARKER.length;
    const buf = new Uint8Array(totalLen);
    let off = 0;
    for (const s of seeds) {
      buf.set(s, off);
      off += s.length;
    }
    const bumpOff = off++;
    buf.set(programBytes, off);
    off += programBytes.length;
    buf.set(PDA_MARKER, off);
    for (let bump = 255; bump >= 0; bump--) {
      buf[bumpOff] = bump;
      const hash = sha256(buf);
      if (!isOnCurve(hash)) {
        return [new PublicKey(hash), bump];
      }
    }
    throw new Error("Unable to find a viable PDA bump seed");
  };
}

// ── Constants ────────────────────────────────────────────────────────

export const RPC_URL = "http://localhost:8899";
export const WS_URL = "ws://localhost:8900";

/** Fixed fee payer — funded via `--mint` on `solana-test-validator`. */
export const FEE_PAYER_SEED = new Uint8Array(32);
FEE_PAYER_SEED[0] = 1;

// ── Helpers ──────────────────────────────────────────────────────────

/**
 * Send `instructions` as one V1 transaction, signed by `signers` (the first
 * pays), with the SDK's default limits unless `limits` says otherwise, and
 * wait until it is confirmed. Throws if it fails, in preflight or after.
 */
export async function sendTx(
  connection: Connection,
  instructions: TransactionInstruction[],
  signers: Keypair[],
  limits?: V1Limits
): Promise<string> {
  const { blockhash } = await connection.getLatestBlockhash();
  const tx = createV1Transaction({
    feePayer: signers[0].publicKey,
    instructions,
    recentBlockhash: blockhash,
    limits,
  });
  await tx.sign(signers);
  const sig = await connection.sendTransaction(tx);
  const { value } = await connection.confirmTransaction(sig, "confirmed");
  if (value.err) throw new Error(`${sig} failed: ${JSON.stringify(value.err)}`);
  return sig;
}

/** What a vector account's balance is. */
export const lamports = async (connection: Connection, address: PublicKey) =>
  Number((await connection.getAccountInfo(address))!.lamports);

/**
 * The tests every scheme with one fixed key shares, as `vector-<name>`:
 * initialize, an empty advance, a mint authority handed over and back, a
 * withdrawal and a close, in that order on one account.
 */
export function describeScheme(name: string, signer: Signer): void {
  describe(`vector-${name}`, () => {
    let connection: Connection;
    let feePayer: Keypair;
    let nonce: Uint8Array;
    const vector = signer.address;

    /** Land a transaction of the account, and follow its nonce. */
    const run = async (
      instructions: TransactionInstruction[],
      more: { before?: TransactionInstruction[]; after?: TransactionInstruction[] } = {}
    ) => {
      const { instructions: all, digest } = await execute({
        signers: [approve(signer, nonce)],
        feePayer: feePayer.publicKey,
        validUntil: NEVER_EXPIRES,
        instructions,
        ...more,
      });
      await sendTx(connection, all, [feePayer]);
      nonce = digest;
    };

    beforeAll(async () => {
      connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
      feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
    });

    afterAll(() => {
      (connection as any)._rpcWebSocket?.close();
    });

    test(`initialize ${name} vector account`, async () => {
      await sendTx(connection, signer.initialize(feePayer.publicKey), [feePayer]);

      const account = await fetchVectorAccount(connection, vector);
      expect(account.bump).toBe(findVectorPda(signer.key.verifier, signer.key.identity)[1]);
      expect(account.systemBump).toBe(findSystemPda(vector)[1]);
      nonce = account.nonce;
    });

    // The verifier program checks the signature in `Verify`; the advance
    // checks that it did.
    test("advance with nothing to run", async () => {
      await run([]);
      expect((await fetchVectorAccount(connection, vector)).nonce).toEqual(nonce);
    });

    // The account signs for the Token program, beside instructions that only
    // the fee payer signs.
    test("a mint authority is handed over, used and handed back", async () => {
      const mint = await Keypair.generate();
      const destination = getAssociatedTokenAddressSync(mint.publicKey, feePayer.publicKey);
      await sendTx(
        connection,
        [
          SystemProgram.createAccount({
            fromPubkey: feePayer.publicKey,
            newAccountPubkey: mint.publicKey,
            space: MINT_SIZE,
            lamports: await connection.getMinimumBalanceForRentExemption(MINT_SIZE),
            programId: TOKEN_PROGRAM_ID,
          }),
          createInitializeMint2Instruction(mint.publicKey, 6, vector, null),
        ],
        [feePayer, mint]
      );

      const handOver = (from: PublicKey, to: PublicKey) =>
        createSetAuthorityInstruction(mint.publicKey, from, AuthorityType.MintTokens, to);
      await run([handOver(vector, feePayer.publicKey)], {
        before: [
          createAssociatedTokenAccountInstruction(
            feePayer.publicKey,
            destination,
            feePayer.publicKey,
            mint.publicKey
          ),
        ],
        after: [
          createMintToInstruction(mint.publicKey, destination, feePayer.publicKey, 10_000),
          handOver(feePayer.publicKey, vector),
        ],
      });

      expect((await getAccount(connection, destination)).amount).toBe(10_000n);
      // `getMint` returns a v1-compat `PublicKey` whose `.equals` reaches into
      // `_bn`, which the v3 one has not: compare base58.
      const { mintAuthority } = await getMint(connection, mint.publicKey);
      expect(mintAuthority!.toBase58()).toBe(vector.toBase58());
    });

    test("withdraw", async () => {
      // A new account holds exactly its rent, and `withdraw` takes only what
      // is above it. So top the account up first.
      await sendTx(
        connection,
        [
          SystemProgram.transfer({
            fromPubkey: feePayer.publicKey,
            toPubkey: vector,
            lamports: 5_000_000,
          }),
        ],
        [feePayer]
      );
      const before = await lamports(connection, vector);
      await run([createWithdrawInstruction(vector, feePayer.publicKey, 1_000n)]);
      expect(await lamports(connection, vector)).toBe(before - 1_000);
    });

    test(`close ${name} vector account`, async () => {
      await run([createCloseInstruction(vector, feePayer.publicKey)]);
      expect(await connection.getAccountInfo(vector)).toBeNull();
    });
  });
}

// ── Keys ─────────────────────────────────────────────────────────────

/** An account, and the private key of its key: the tests' wallet. */
export type Signer = Account & { sign: SignBytes };

/** The last slot there is: a transaction that never expires. */
export const NEVER_EXPIRES = 2n ** 64n - 1n;

/** `signer`'s approval at `nonce`, which it signs. */
export const approve = (signer: Signer, nonce: Uint8Array): SigningApproval => ({
  ...signer.at(nonce),
  sign: signer.sign,
});

/** A scheme's account of a fixed key, as a wallet would sign: the tests' own. */
export const ed25519Key = (seed: Uint8Array): Signer => ({
  ...account(ed25519Public(ed25519.getPublicKey(seed))),
  sign: (bytes) => ed25519.sign(bytes, seed),
});

export const secp256k1Key = (seed: Uint8Array): Signer => ({
  ...account(secp256k1Public(secp256k1.getPublicKey(seed, true))),
  sign: (digest) => secp256k1.sign(digest, seed).toBytes("compact"),
});

/** `personal_sign`: the wallet's own prefix and hash, and `v` from 27. */
export const ethereumKey = (seed: Uint8Array): Signer => {
  const address = keccak_256(secp256k1.getPublicKey(seed, false).slice(1)).slice(12);
  return {
    ...account(eip191(address)),
    sign: (bytes) => {
      const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${bytes.length}`);
      const signature = secp256k1.sign(keccak_256(Uint8Array.of(...prefix, ...bytes)), seed);
      return Uint8Array.of(...signature.toCompactRawBytes(), 27 + signature.recovery);
    },
  };
};

export const falcon512Key = (seed: Uint8Array): Signer => {
  const { publicKey, secretKey } = falcon512.keygen(seed);
  return { ...account(falcon512Public(publicKey)), sign: (bytes) => falcon512.sign(bytes, secretKey) };
};

export const mldsa44Key = (seed: Uint8Array): Signer => {
  const { publicKey, secretKey } = ml_dsa44.keygen(seed);
  return { ...account(mldsa44(publicKey)), sign: (bytes) => ml_dsa44.sign(bytes, secretKey) };
};
