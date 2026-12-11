/**
 * `fixtures/vectors.json`, written by reference signers in Rust and checked
 * there by `vectors_are_what_the_program_and_sdk_compute`: one advance
 * signed by every scheme, Ed25519 over a nonce account, with a passthrough,
 * an expiry and the `Verify` of each signer. The SDK must rebuild every byte
 * of it and accept every signature the programs accept.
 */
import { expect, test } from "vitest";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { readFileSync } from "fs";
import {
  ED25519,
  EIP191,
  FALCON512,
  MLDSA44,
  mldsa44Identity,
  SECP256K1,
  WINTERNITZ,
  XMSS,
  AdvanceSigner,
  advanceMessage,
  createAdvanceInstructions,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  findSystemPda,
  findVectorPda,
  signedNonce,
  vectorSeed,
  verifyAdvanceTransaction,
} from "../src/index.js";
import { verifyAdvanceSignature } from "./helpers.js";

const SCHEMES = [ED25519, EIP191, SECP256K1, FALCON512, MLDSA44, WINTERNITZ, XMSS];

const fixture = JSON.parse(
  readFileSync(new URL("../../../fixtures/vectors.json", import.meta.url), "utf8")
);
const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const json = (ix: TransactionInstruction) => ({
  programId: ix.programId.toBase58(),
  keys: ix.keys.map(({ pubkey, isSigner, isWritable }) => ({
    pubkey: pubkey.toBase58(),
    isSigner,
    isWritable,
  })),
  data: hex(ix.data),
});

const validUntil = BigInt(fixture.validUntil);
const feePayer = new PublicKey(fixture.feePayer);
const nonceAccount = new PublicKey(fixture.nonceAccount);
const nonceAccountNonce = bytes(fixture.nonceAccountNonce);
const listed = fixture.signers.map((signer: any, i: number) => ({
  scheme: SCHEMES[i],
  // ML-DSA-44's is 20,544 bytes: the fixture gives the public key, and the
  // seed and address below check that it is prepared here as in Rust.
  identity: signer.identity ? bytes(signer.identity) : mldsa44Identity(bytes(signer.publicKey)),
  // Offline, its check takes the public key.
  current: signer.publicKey ? bytes(signer.publicKey) : undefined,
  nonce: bytes(signer.nonce),
  nextKey: bytes(signer.nextKey),
  signature: bytes(signer.signature),
  json: signer,
}));
// Each signs over its own nonce, or for Ed25519 its nonce account's with its own.
const signers = listed.map((s: any) => ({
  scheme: s.scheme,
  identity: s.identity,
  nextKey: s.nextKey,
  ...(s.scheme === ED25519
    ? { nonceAccount, nonce: signedNonce(nonceAccountNonce, s.nonce) }
    : { nonce: s.nonce }),
}));
const passthrough = createPassthroughInstruction([{ scheme: ED25519, identity: listed[0].identity }], [
  createWithdrawSubinstruction(ED25519, listed[0].identity, feePayer, 1_000n),
]);

const message = advanceMessage(signers, [], [passthrough], feePayer, validUntil);
const instructions = createAdvanceInstructions(
  message,
  listed.map((s: any, i: number) => ({ ...signers[i], signature: s.signature })),
  validUntil
);
const verifies = instructions.slice(0, -1);
const advance = instructions[instructions.length - 1];
const vectors = listed.map(({ scheme, identity, nonce, current }: any) => ({ scheme, identity, nonce, current }));

test("every scheme's account, message and instruction bytes match Rust", () => {
  expect(listed.map((s: any) => s.json.verifier)).toEqual(SCHEMES.map((s) => s.verifier.toBase58()));
  expect(json(passthrough)).toEqual(fixture.passthrough);
  expect(verifies.map(json)).toEqual(fixture.verifies);
  expect(json(advance)).toEqual(fixture.advance);

  expect(hex(message)).toBe(fixture.message);

  for (const [i, s] of listed.entries()) {
    const [vector, bump] = findVectorPda(s.scheme, s.identity);
    expect(vector.toBase58()).toBe(s.json.vector);
    expect(bump).toBe(s.json.bump);
    expect(hex(vectorSeed(s.scheme, s.identity))).toBe(s.json.seed);
    expect(findSystemPda(vector)[0].toBase58()).toBe(s.json.systemPda);
    expect(hex(signers[i].nonce)).toBe(s.json.signedOver);
    const { scheme, identity, nextKey, nonce } = s;
    const alone = advanceMessage([{ scheme, identity, nextKey, nonce }], [], [passthrough], feePayer);
    expect(hex(alone)).toBe(s.json.aloneMessage);
  }
});

test("the SDK accepts every signature the programs accept", () => {
  const verified = verifyAdvanceTransaction({
    transaction: [...verifies, advance, passthrough],
    vectors,
    nonceAccounts: [
      { address: nonceAccount, nonce: nonceAccountNonce, vector: findVectorPda(ED25519, listed[0].identity)[0] },
    ],
    feePayer,
    slot: validUntil,
  });
  expect(hex(verified.message)).toBe(fixture.message);
  expect(verified.signers.map((s) => s.ok)).toEqual(listed.map(() => true));
  expect(verified.ok).toBe(true);

  // A one-signer check of each fails: the message takes in every signer.
  for (const s of listed) {
    expect(() =>
      verifyAdvanceSignature(
        { scheme: s.scheme, identity: s.identity, nextKey: s.nextKey },
        s.nonce,
        [],
        [passthrough],
        s.signature,
        feePayer,
        validUntil
      )
    ).toThrow();
  }

  // Past its expiry, nothing verifies.
  const expired = verifyAdvanceTransaction({
    transaction: [...verifies, advance, passthrough],
    vectors,
    nonceAccounts: [
      { address: nonceAccount, nonce: nonceAccountNonce, vector: findVectorPda(ED25519, listed[0].identity)[0] },
    ],
    feePayer,
    slot: validUntil + 1n,
  });
  expect(expired.ok).toBe(false);
});
