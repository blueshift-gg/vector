/**
 * `fixtures/vectors.json`, written by reference signers in Rust and checked
 * there by `vectors_are_what_the_program_and_sdk_compute`: one advance
 * signed by every scheme, Ed25519 over a nonce account, with a passthrough,
 * an expiry and the `Verify` of each signer, which the programs take there.
 * The SDK must rebuild every byte of it.
 */
import { expect, test } from "vitest";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { readFileSync } from "fs";
import {
  advanceMessage,
  createAdvanceInstructions,
  createPassthroughInstruction,
  createWithdrawInstruction,
  findSystemPda,
  findVectorPda,
  signedNonce,
  vectorSeed,
} from "../src/index.js";
import { ED25519 } from "../src/schemes/ed25519.js";
import { EIP191 } from "../src/schemes/eip191.js";
import { FALCON512 } from "../src/schemes/falcon512.js";
import { MLDSA44 } from "../src/schemes/mldsa44.js";
import { SECP256K1 } from "../src/schemes/secp256k1.js";
import { WINTERNITZ } from "../src/schemes/winternitz.js";
import { XMSS } from "../src/schemes/xmss.js";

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
  verifier: SCHEMES[i],
  identity: bytes(signer.identity),
  nonce: bytes(signer.nonce),
  nextKey: bytes(signer.nextKey),
  signature: bytes(signer.signature),
  json: signer,
}));
// Each signs over its own nonce, or for Ed25519 its nonce account's with its own.
const signers = listed.map((s: any) => ({
  verifier: s.verifier,
  identity: s.identity,
  nextKey: s.nextKey,
  ...(s.verifier === ED25519
    ? { nonceAccount, nonce: signedNonce(nonceAccountNonce, s.nonce) }
    : { nonce: s.nonce }),
}));
const passthrough = createPassthroughInstruction([{ verifier: ED25519, identity: listed[0].identity }], [
  createWithdrawInstruction(findVectorPda(ED25519, listed[0].identity)[0], feePayer, 1_000n),
]);

const message = advanceMessage(signers, [], [passthrough], feePayer, validUntil);
const instructions = createAdvanceInstructions(
  message,
  listed.map((s: any, i: number) => ({ ...signers[i], signature: s.signature })),
  validUntil
);
const verifies = instructions.slice(0, -1);
const advance = instructions[instructions.length - 1];

test("every scheme's account, message and instruction bytes match Rust", () => {
  expect(listed.map((s: any) => s.json.verifier)).toEqual(SCHEMES.map((s) => s.toBase58()));
  expect(json(passthrough)).toEqual(fixture.passthrough);
  expect(verifies.map(json)).toEqual(fixture.verifies);
  expect(json(advance)).toEqual(fixture.advance);

  expect(hex(message)).toBe(fixture.message);

  for (const [i, s] of listed.entries()) {
    const [vector, bump] = findVectorPda(s.verifier, s.identity);
    expect(vector.toBase58()).toBe(s.json.vector);
    expect(bump).toBe(s.json.bump);
    expect(hex(vectorSeed(s.verifier, s.identity))).toBe(s.json.seed);
    expect(findSystemPda(vector)[0].toBase58()).toBe(s.json.systemPda);
    expect(hex(signers[i].nonce)).toBe(s.json.signedOver);
    const { verifier, identity, nextKey, nonce } = s;
    const alone = advanceMessage([{ verifier, identity, nextKey, nonce }], [], [passthrough], feePayer);
    expect(hex(alone)).toBe(s.json.aloneMessage);
  }
});
