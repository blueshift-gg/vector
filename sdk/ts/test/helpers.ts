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
  advanceMessage,
  createCloseSubinstruction,
  createInitializeInstruction,
  createV1Transaction,
  createWithdrawSubinstruction,
  fetchVectorAccount,
  findVectorPda,
  createPassthroughInstruction,
  signAdvanceInstructions,
} from "../src/index.js";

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

/**
 * SPL mint-authority round-trip: temporarily hands a mint's authority from
 * the vector PDA to an EOA, mints, and hands it back — all authorised by a
 * single signed `advance` whose message commits to a sibling `passthrough`
 * (running the PDA→EOA `set_authority` CPI) plus the `mint_to` + EOA→PDA
 * `set_authority` post-instructions. Mirrors the Rust `Key::round_trip_spl`.
 * Returns the advanced nonce.
 *
 * `signAdvance` is the scheme's signer closure already bound to its key and
 * the fee payer: `(nonce, pre, post) => [verify, advance]`. The
 * passthrough is built here and threaded through `post`, so the closure
 * stays signer-only.
 */
export async function splMintAuthorityRoundTrip(
  connection: Connection,
  feePayer: Keypair,
  verifier: PublicKey,
  identity: Uint8Array,
  vectorPda: PublicKey,
  currentNonce: Uint8Array,
  signAdvance: (
    nonce: Uint8Array,
    pre: TransactionInstruction[],
    post: TransactionInstruction[]
  ) => TransactionInstruction[],
  // Top-level instructions placed BEFORE `advance`. Committed to by the
  // message, so threaded through both the signer closure and the nextNonce
  // recompute.
  extraPreInstructions: TransactionInstruction[] = []
): Promise<Uint8Array> {
  // 1. Create a mint with authority = vectorPda.
  const mint = await Keypair.generate();
  const rentExempt = await connection.getMinimumBalanceForRentExemption(
    MINT_SIZE
  );
  const createMintTx = [
    SystemProgram.createAccount({
      fromPubkey: feePayer.publicKey,
      newAccountPubkey: mint.publicKey,
      space: MINT_SIZE,
      lamports: rentExempt,
      programId: TOKEN_PROGRAM_ID,
    }),
    createInitializeMint2Instruction(mint.publicKey, 6, vectorPda, null)
  ];
  await sendTx(connection, createMintTx, [feePayer, mint]);

  // 2. Create an associated token account for the fee payer.
  const destination = getAssociatedTokenAddressSync(
    mint.publicKey,
    feePayer.publicKey
  );
  await sendTx(
    connection,
    [
      createAssociatedTokenAccountInstruction(
        feePayer.publicKey,
        destination,
        feePayer.publicKey,
        mint.publicKey
      )
    ],
    [feePayer]
  );

  // 3. Tx layout: [verify, advance, passthrough(set_authority PDA→EOA), mint_to,
  //    set_authority EOA→PDA]
  const pdaToEoa = createSetAuthorityInstruction(
    mint.publicKey,
    vectorPda,
    AuthorityType.MintTokens,
    feePayer.publicKey
  );
  const mintToIx = createMintToInstruction(
    mint.publicKey,
    destination,
    feePayer.publicKey,
    10_000
  );
  const eoaToPda = createSetAuthorityInstruction(
    mint.publicKey,
    feePayer.publicKey,
    AuthorityType.MintTokens,
    vectorPda
  );

  // 4. Sign + submit. The PDA→EOA CPI lives in a `passthrough` ix that
  //    follows `advance`; advance's message commits to the passthrough's
  //    bytes (plus mint_to + EOA→PDA) via post-instructions. Any
  //    `extraPreInstructions` are committed to as pre-instructions and
  //    must appear before `advance` in the actual transaction in the
  //    same order.
  const passthroughIx = createPassthroughInstruction([{ verifier: verifier, identity }], [pdaToEoa]);
  const postIxs = [passthroughIx, mintToIx, eoaToPda];
  const advanceIxs = signAdvance(currentNonce, extraPreInstructions, postIxs);
  await sendTx(
    connection,
    [...extraPreInstructions, ...advanceIxs, ...postIxs],
    [feePayer]
  );

  // 5. Verify: nonce advanced to the message, tokens minted, authority back.
  const nextNonce = advanceMessage([{ verifier: verifier, identity, nonce: currentNonce }], extraPreInstructions, postIxs, feePayer.publicKey);

  const account = await fetchVectorAccount(connection, verifier, identity);
  expect(Buffer.from(account.nonce)).toEqual(Buffer.from(nextNonce));

  const tokenInfo = await getAccount(connection, destination);
  expect(tokenInfo.amount).toBe(BigInt(10_000));

  const mintInfo = await getMint(connection, mint.publicKey);
  // `getMint` returns `mintAuthority` as a v1-compat `PublicKey` whose
  // `.equals` reaches into `_bn`; the v3 `PublicKey` has no `_bn`, so compare
  // base58 strings instead.
  expect(mintInfo.mintAuthority!.toBase58()).toBe(vectorPda.toBase58());

  return nextNonce;
}

/**
 * The tests every scheme with one fixed key shares, as `vector-<name>`:
 * initialize, an empty advance, the SPL round trip, a withdrawal and a close,
 * in that order on one account. `sign` signs an advance's message with the
 * key of `identity`.
 */
export function describeScheme(
  name: string,
  verifier: PublicKey,
  identity: Uint8Array,
  sign: (message: Uint8Array) => Uint8Array
): void {
  describe(`vector-${name}`, () => {
    let connection: Connection;
    let feePayer: Keypair;
    let currentNonce: Uint8Array;
    const [vectorPda, vectorBump] = findVectorPda(verifier, identity);

    /** A signed advance at the current nonce, and the nonce it moves to. */
    const signAdvance = (
      pre: TransactionInstruction[],
      post: TransactionInstruction[],
      nonce = currentNonce
    ) =>
      signAdvanceInstructions({ verifier, identity, nonce }, sign, pre, post, feePayer.publicKey);
    const nextNonce = (post: TransactionInstruction[]) =>
      advanceMessage([{ verifier, identity, nonce: currentNonce }], [], post, feePayer.publicKey);

    beforeAll(async () => {
      connection = new Connection(RPC_URL, { commitment: "confirmed", wsEndpoint: WS_URL });
      feePayer = await Keypair.fromSeed(FEE_PAYER_SEED);
    });

    afterAll(() => {
      (connection as any)._rpcWebSocket?.close();
    });

    test(`initialize ${name} vector account`, async () => {
      await sendTx(
        connection,
        [createInitializeInstruction(feePayer.publicKey, verifier, identity)],
        [feePayer]
      );

      const account = await fetchVectorAccount(connection, verifier, identity);
      expect(account.bump).toBe(vectorBump);
      currentNonce = new Uint8Array(account.nonce);
    });

    // The verifier program checks the signature in `Verify`; the advance
    // checks that it did.
    test("advance with empty payload", async () => {
      await sendTx(connection, signAdvance([], []), [feePayer]);
      currentNonce = nextNonce([]);

      const account = await fetchVectorAccount(connection, verifier, identity);
      expect(account.nonce).toEqual(currentNonce);
    });

    test("advance round-trips SPL mint authority", async () => {
      currentNonce = await splMintAuthorityRoundTrip(
        connection,
        feePayer,
        verifier,
        identity,
        vectorPda,
        currentNonce,
        (nonce, pre, post) => signAdvance(pre, post, nonce)
      );
    });

    test("withdraw lamports via advance", async () => {
      // A new account holds exactly its rent, and `withdraw` takes only what
      // is above it. So top the account up first.
      await sendTx(
        connection,
        [
          SystemProgram.transfer({
            fromPubkey: feePayer.publicKey,
            toPubkey: vectorPda,
            lamports: 5_000_000,
          }),
        ],
        [feePayer]
      );
      const before = (await connection.getAccountInfo(vectorPda))!.lamports;
      const amount = 1_000n;

      const passthrough = createPassthroughInstruction(
        [{ verifier, identity }],
        [createWithdrawSubinstruction(verifier, identity, feePayer.publicKey, amount)]
      );
      await sendTx(connection, [...signAdvance([], [passthrough]), passthrough], [feePayer]);
      currentNonce = nextNonce([passthrough]);

      const after = (await connection.getAccountInfo(vectorPda))!.lamports;
      expect(Number(after)).toBe(Number(before) - Number(amount));
    });

    test(`close ${name} vector account via advance`, async () => {
      const passthrough = createPassthroughInstruction(
        [{ verifier, identity }],
        [createCloseSubinstruction(verifier, identity, feePayer.publicKey)]
      );
      await sendTx(connection, [...signAdvance([], [passthrough]), passthrough], [feePayer]);

      expect(await connection.getAccountInfo(vectorPda)).toBeNull();
    });
  });
}
