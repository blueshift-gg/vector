/**
 * Offline verification tests — NO validator. Per-scheme sign → verify
 * round trips, tamper detection, on-chain-acceptance parity for malleated
 * (high-S) secp256k1 signatures, and the cross-language digest pin shared
 * with `crates/core/tests/verify.rs`.
 */
import { describe, test, expect } from "vitest";
import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";

import {
  ED25519,
  EIP191,
  FALCON512,
  SECP256K1,
  advanceVectorDigest,
  ed25519Identity,
  eip191EthAddress,
  falcon512Identity,
  falcon512Keygen,
  mldsa44Keygen,
  createInitializeMlDsa44,
  mldsa44Identity,
  MLDSA44_IDENTITY_LEN,
  MLDSA44,
  MLDSA44_VERIFIER,
  PROGRAM_ID,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  findVectorPda,
  vectorSeed,
  secp256k1CompressedPubkey,
  signDigestEip191,
  signAdvanceInstructionsEd25519,
  signAdvanceInstructionsEip191,
  signAdvanceInstructionsFalcon512,
  signAdvanceInstructionsMlDsa44,
  signAdvanceInstructionsSecp256k1,
} from "../src/index.js";
import {
  IdentityMismatchError,
  MalformedSignatureError,
  SignatureVerificationError,
} from "../src/index.js";

import { sha256 } from "../src/bytes.js";
import { verifyAdvanceSignature } from "./helpers.js";

const NONCE = new Uint8Array(32).fill(0x01);
const SYSTEM_PROGRAM = new PublicKey("11111111111111111111111111111111");

const addr = (b: number) => new PublicKey(new Uint8Array(32).fill(b));
const meta = (b: number, isSigner: boolean, isWritable: boolean) => ({
  pubkey: addr(b),
  isSigner,
  isWritable,
});

/**
 * Deterministic pre/post instructions: the advance sits at index 2, so
 * every round trip below also exercises the non-zero sysvar index footer.
 * Byte-identical to `fixed_ix_lists` in `crates/core/tests/verify.rs`.
 */
function fixedIxLists() {
  const pre = new TransactionInstruction({
    programId: SYSTEM_PROGRAM,
    keys: [meta(0x11, true, true), meta(0x22, false, false)],
    data: Buffer.from([1, 2, 3, 4]),
  });
  const post = new TransactionInstruction({
    programId: SYSTEM_PROGRAM,
    keys: [meta(0x33, false, true), meta(0x44, false, false)],
    data: Buffer.from([9, 9]),
  });
  return { pre: [pre], post: [post] };
}

/**
 * The signature of a one-signer advance: the data of its `Verify` after the
 * digest and the tag of no next key.
 */
function sigOf([verify, advance]: TransactionInstruction[]): Uint8Array {
  expect(advance.data.length).toBe(1 + 8);
  expect(verify.data[0]).toBe(0);
  return new Uint8Array(verify.data.subarray(1));
}

/** Negate `s` — the high-S malleated twin of a (noble-produced) low-S sig. */
function malleateHighS(compact: Uint8Array): Uint8Array {
  const sig = secp256k1.Signature.fromBytes(compact, "compact");
  return new secp256k1.Signature(sig.r, secp256k1.CURVE.n - sig.s).toBytes("compact");
}

// ── Round trips (advance NOT at index 0 — the footer regression case) ─

describe("sign → verify round trips", () => {
  test("ed25519 returns the digest (= next nonce)", () => {
    const key = new Uint8Array(32).fill(0x42);
    const pubkey = ed25519Identity(key);
    const { pre, post } = fixedIxLists();

    const advance = signAdvanceInstructionsEd25519(key, NONCE, pre, post);
    const digest = verifyAdvanceSignature({ scheme: ED25519, identity: pubkey }, NONCE, pre, post, sigOf(advance));

    const expected = advanceVectorDigest({ scheme: ED25519, identity: pubkey }, NONCE, pre, post).digest;
    expect(bytesToHex(digest)).toBe(bytesToHex(expected));
  });

  test("secp256k1 (64-byte compact, raw digest) + high-S twin", () => {
    const key = new Uint8Array(32).fill(0x42);
    const pubkey = secp256k1CompressedPubkey(key);
    const { pre, post } = fixedIxLists();

    const advance = signAdvanceInstructionsSecp256k1(key, NONCE, pre, post);
    const wire = sigOf(advance);
    const digest = verifyAdvanceSignature({ scheme: SECP256K1, identity: pubkey }, NONCE, pre, post, wire);
    expect(digest.length).toBe(32);

    // On-chain `solana-secp256k1-ecdsa` accepts both s normalizations, so
    // the offline check must accept the malleated twin too.
    expect(() =>
      verifyAdvanceSignature(
        { scheme: SECP256K1, identity: pubkey },
        NONCE,
        pre,
        post,
        malleateHighS(wire)
      )
    ).not.toThrow();
  });

  test("eip191 (65-byte r||s||v, envelope, address recovery) + high-S twin", () => {
    const key = new Uint8Array(32).fill(0x43);
    const ethAddress = eip191EthAddress(key);
    const { pre, post } = fixedIxLists();

    const advance = signAdvanceInstructionsEip191(key, NONCE, pre, post);
    const wire = sigOf(advance);
    const digest = verifyAdvanceSignature({ scheme: EIP191, identity: ethAddress }, NONCE, pre, post, wire);
    expect(digest.length).toBe(32);

    // High-S twin: the recovery id's parity bit flips with the negated s,
    // recovering the same key — what `sol_secp256k1_recover` does on-chain.
    const malleated = wire.slice();
    malleated.set(malleateHighS(wire.subarray(0, 64)), 0);
    malleated[64] ^= 1;
    expect(() =>
      verifyAdvanceSignature({ scheme: EIP191, identity: ethAddress }, NONCE, pre, post, malleated)
    ).not.toThrow();
  });

  test("falcon512 (zero-padded wire signature, prepared key as identity)", () => {
    const keypair = falcon512Keygen(new Uint8Array(48).fill(0x54));
    const signer = { scheme: FALCON512, identity: falcon512Identity(keypair.publicKey) };
    const { pre, post } = fixedIxLists();

    const advance = signAdvanceInstructionsFalcon512(keypair, NONCE, pre, post);
    const signature = sigOf(advance);
    const digest = verifyAdvanceSignature(signer, NONCE, pre, post, signature);
    expect(digest.length).toBe(32);


    // Same signature against a tampered nonce must fail.
    const badNonce = new Uint8Array(NONCE);
    badNonce[0] ^= 0x01;
    expect(() =>
      verifyAdvanceSignature(signer, badNonce, pre, post, signature)
    ).toThrow(SignatureVerificationError);
  });

  test("mldsa44 (the prepared key as identity, the public key offline, empty context)", () => {
    const keypair = mldsa44Keygen(new Uint8Array(32).fill(0x44));
    const identity = mldsa44Identity(keypair.publicKey);
    const signer = { scheme: MLDSA44, identity, current: keypair.publicKey };
    const { pre, post } = fixedIxLists();

    const instructions = signAdvanceInstructionsMlDsa44(keypair, NONCE, pre, post);
    const { message } = advanceVectorDigest({ scheme: MLDSA44, identity }, NONCE, pre, post);
    expect(instructions[0].keys.map(({ pubkey }) => pubkey.toBase58())).toEqual([
      findVectorPda(MLDSA44, identity)[0].toBase58(),
      new PublicKey(message).toBase58(),
    ]);
    const signature = sigOf(instructions);
    expect(signature.length).toBe(2420);
    const digest = verifyAdvanceSignature(signer, NONCE, pre, post, signature);
    expect(digest).toEqual(advanceVectorDigest({ scheme: MLDSA44, identity }, NONCE, pre, post).digest);

    const badNonce = new Uint8Array(NONCE);
    badNonce[0] ^= 0x01;
    expect(() => verifyAdvanceSignature(signer, badNonce, pre, post, signature)).toThrow(
      SignatureVerificationError
    );
    // A flipped bit in the challenge, in the response and in the hint.
    for (const at of [0, 100, 2419]) {
      const tampered = new Uint8Array(signature);
      tampered[at] ^= 0x01;
      expect(() => verifyAdvanceSignature(signer, NONCE, pre, post, tampered)).toThrow(
        SignatureVerificationError
      );
    }
    // Another key's public key is not the identity's, and its signature is
    // not this key's.
    const other = mldsa44Keygen(new Uint8Array(32).fill(0x45));
    expect(() =>
      verifyAdvanceSignature({ ...signer, current: other.publicKey }, NONCE, pre, post, signature)
    ).toThrow(SignatureVerificationError);
    expect(MLDSA44.verify(other.publicKey, { digest, signature }, mldsa44Identity(other.publicKey))).toBe(false);
    // Nor does the identity stand in for the public key.
    expect(() => verifyAdvanceSignature({ scheme: MLDSA44, identity }, NONCE, pre, post, signature)).toThrow();

    // One transaction: the verifier prepares the key into a scratch account,
    // three `initialize`s copy it from there, and the verifier closes it.
    const [payer, scratch] = [addr(0x33), addr(0x34)];
    const initialize = createInitializeMlDsa44(payer, scratch, 7, keypair.publicKey);
    expect(initialize.map(({ programId }) => programId.toBase58())).toEqual(
      [SystemProgram.programId, MLDSA44_VERIFIER, PROGRAM_ID, PROGRAM_ID, PROGRAM_ID, MLDSA44_VERIFIER].map(
        (id) => id.toBase58()
      )
    );
    expect(new Uint8Array(initialize[1].data)).toEqual(keypair.publicKey);
    for (const copy of initialize.slice(2, 5)) {
      expect(new Uint8Array(copy.data)).toEqual(Uint8Array.of(2, ...MLDSA44_VERIFIER.toBytes()));
      expect(copy.keys.map(({ pubkey }) => pubkey.toBase58())).toEqual(
        [payer, findVectorPda(MLDSA44, identity)[0], SystemProgram.programId, scratch].map((key) => key.toBase58())
      );
    }
    expect(initialize[5].data.length).toBe(0);
    expect(initialize[5].keys.map(({ pubkey }) => pubkey.toBase58())).toEqual([scratch, payer].map((key) => key.toBase58()));

    // Shared with the Rust client: the prepared key, its seed and PDA.
    const pinnedIdentity = mldsa44Identity(new Uint8Array(1312).fill(0x44));
    expect(pinnedIdentity.length).toBe(MLDSA44_IDENTITY_LEN);
    expect(Buffer.from(sha256(pinnedIdentity)).toString("hex")).toBe(
      "d854c96cb4ee10c6b57efad2934902fda033eb4c47709c59e815fc090337ab01"
    );
    expect(Buffer.from(vectorSeed(MLDSA44, pinnedIdentity)).toString("hex")).toBe(
      "a50f9bbb90370dcd603debdeb8c08cae2f1421cd2030961e526cdf8076c669b2"
    );
    const [pda, bump] = findVectorPda(MLDSA44, pinnedIdentity);
    expect(pda.toString()).toBe("H5JWFnn11nnKqGojgC6J6XGPC25to45nNYhs3xVJu7uc");
    expect(bump).toBe(253);
    const passthrough = createPassthroughInstruction([{ scheme: MLDSA44, identity: pinnedIdentity }], [
      createWithdrawSubinstruction(MLDSA44, pinnedIdentity, addr(9), 1234n),
    ]);
    const pinned = advanceVectorDigest({ scheme: MLDSA44, identity: pinnedIdentity }, new Uint8Array(32).fill(255), [], [passthrough]).digest;
    expect(Buffer.from(pinned).toString("hex")).toBe(
      "a543c318c650f2dd3dbc8365fee31619bdb325ac7b98f4887198d1293f882370"
    );
  });
});

// ── Tamper detection ─────────────────────────────────────────────────

describe("tamper detection", () => {
  const key = new Uint8Array(32).fill(0x42);
  const pubkey = ed25519Identity(key);
  const { pre, post } = fixedIxLists();
  const signature = sigOf(signAdvanceInstructionsEd25519(key, NONCE, pre, post));

  test("any tampered committed byte fails verification", () => {
    // Instruction data.
    const a = fixedIxLists();
    a.pre[0].data[0] ^= 0x01;
    expect(() =>
      verifyAdvanceSignature({ scheme: ED25519, identity: pubkey }, NONCE, a.pre, a.post, signature)
    ).toThrow(SignatureVerificationError);

    // Account pubkey.
    const b = fixedIxLists();
    b.post[0].keys[0].pubkey = addr(0x55);
    expect(() =>
      verifyAdvanceSignature({ scheme: ED25519, identity: pubkey }, NONCE, b.pre, b.post, signature)
    ).toThrow(SignatureVerificationError);

    // Nonce.
    const badNonce = new Uint8Array(NONCE);
    badNonce[31] ^= 0x01;
    expect(() =>
      verifyAdvanceSignature({ scheme: ED25519, identity: pubkey }, badNonce, pre, post, signature)
    ).toThrow(SignatureVerificationError);

    // Identity (a different — still valid — pubkey).
    const other = ed25519Identity(new Uint8Array(32).fill(0x43));
    expect(() =>
      verifyAdvanceSignature({ scheme: ED25519, identity: other }, NONCE, pre, post, signature)
    ).toThrow(SignatureVerificationError);
  });
});

// ── EIP-191 recovery byte ────────────────────────────────────────────

describe("eip191 recovery byte", () => {
  const key = new Uint8Array(32).fill(0x43);
  const ethAddress = eip191EthAddress(key);
  const { pre, post } = fixedIxLists();
  const signature = sigOf(signAdvanceInstructionsEip191(key, NONCE, pre, post));

  test("wallet 27/28 form is accepted, as on chain", () => {
    const legacy = new Uint8Array(signature);
    legacy[64] = signature[64] + 27; // what Ethereum tooling emits
    expect(() =>
      verifyAdvanceSignature({ scheme: EIP191, identity: ethAddress }, NONCE, pre, post, legacy)
    ).not.toThrow();
  });

  test("a recovery byte outside 0..=3 and 27..=30 is malformed", () => {
    const bad = new Uint8Array(signature);
    bad[64] = 4;
    expect(() =>
      verifyAdvanceSignature({ scheme: EIP191, identity: ethAddress }, NONCE, pre, post, bad)
    ).toThrow(MalformedSignatureError);
  });

  test("signature from a different key reports an identity mismatch", () => {
    // The right digest, signed by another key.
    const digest = advanceVectorDigest({ scheme: EIP191, identity: ethAddress }, NONCE, pre, post).digest;
    const other = signDigestEip191(new Uint8Array(32).fill(0x44), digest);
    expect(() =>
      verifyAdvanceSignature({ scheme: EIP191, identity: ethAddress }, NONCE, pre, post, other)
    ).toThrow(IdentityMismatchError);
  });
});

// ── Cross-language digest pin ────────────────────────────────────────

/**
 * Digest of the deterministic layout in `fixedIxLists` (ed25519 identity
 * from seed 0x42·32, nonce 0x01·32, no fee payer, its Verify at index 1, the advance at index 2).
 * `crates/core/tests/verify.rs` pins the SAME constant — if either
 * implementation drifts (hashing, sysvar serialization, flag promotion,
 * index footer), its half of the pin breaks.
 */
const PINNED_DIGEST_HEX =
  "2a84d5a61a29a78c4d8ecd15856a818d99761017745410d72b05a9a209a5a9cc";

describe("cross-language digest pin", () => {
  test("digest matches the constant pinned by the Rust suite", () => {
    const key = new Uint8Array(32).fill(0x42);
    const pubkey = ed25519Identity(key);
    const { pre, post } = fixedIxLists();

    const digest = advanceVectorDigest({ scheme: ED25519, identity: pubkey }, NONCE, pre, post).digest;
    expect(bytesToHex(digest)).toBe(PINNED_DIGEST_HEX);

    // And the pinned digest is exactly what a signer commits to.
    const advance = signAdvanceInstructionsEd25519(key, NONCE, pre, post);
    const verified = verifyAdvanceSignature({ scheme: ED25519, identity: pubkey }, NONCE, pre, post, sigOf(advance));
    expect(bytesToHex(verified)).toBe(PINNED_DIGEST_HEX);
  });
});

// ── Revocation (inert advance) ───────────────────────────────────────

/**
 * Revocation digest for (ed25519 identity from seed 0x42·32, nonce
 * 0x01·32): an inert advance, empty pre/post, no fee payer.
 * `crates/core/tests/verify.rs` pins the SAME constant — if either
 * implementation drifts, its half of the pin breaks.
 */
const PINNED_REVOCATION_DIGEST_HEX =
  "ff993fc05330f763351e888d9ad39922d824a780b3291ee9da59881eae5379db";

describe("revocation (inert advance)", () => {
  test("round trip + cross-language pin", () => {
    const key = new Uint8Array(32).fill(0x42);
    const pubkey = ed25519Identity(key);

    // A revocation is just an advance with empty pre/post, so it verifies
    // through the ordinary advance verifier with empty arrays.
    const revocation = signAdvanceInstructionsEd25519(key, NONCE, [], []);
    const digest = verifyAdvanceSignature({ scheme: ED25519, identity: pubkey }, NONCE, [], [], sigOf(revocation));

    expect(bytesToHex(digest)).toBe(bytesToHex(advanceVectorDigest({ scheme: ED25519, identity: pubkey }, NONCE, [], []).digest));
    expect(bytesToHex(digest)).toBe(PINNED_REVOCATION_DIGEST_HEX);
  });
});
