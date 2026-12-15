/**
 * `fixtures/vectors.json`, written by reference signers in Rust and checked
 * there by `vectors_are_what_the_program_and_sdk_compute`: one advance
 * signed by every scheme, Ed25519 over a nonce account, with a passthrough,
 * an expiry and the `Verify` of each signer, which the programs take there.
 * The SDK must rebuild every byte of it.
 */
import { expect, test } from "vitest";
import { PublicKey, SYSVAR_INSTRUCTIONS_PUBKEY, TransactionInstruction } from "@solana/web3.js";
import { readFileSync } from "fs";
import { createWithdrawInstruction, prepare, vectorSigner } from "../src/index.js";
import { findSystemPda, findVectorPda } from "../src/address.js";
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
  // It holds no key: the signatures are the fixture's.
  signer: vectorSigner({
    verifier: SCHEMES[i],
    identity: bytes(signer.identity),
    next: signer.next === null ? undefined : bytes(signer.next),
    accounts: signer.next === null ? undefined : [SYSVAR_INSTRUCTIONS_PUBKEY],
    signatureLength: bytes(signer.signature).length,
    sign: () => {
      throw new Error("no key");
    },
  }),
  nonce: bytes(signer.nonce),
  json: signer,
}));
const [{ signer: ed25519 }] = listed;

test("every scheme's account, digest and instruction bytes match Rust", () => {
  expect(listed.map((s: any) => s.json.verifier)).toEqual(SCHEMES.map((s) => s.toBase58()));
  const { digest, finish } = prepare({
    // Each signs over its own nonce, or for Ed25519 its nonce account's with its own.
    signers: listed.map(({ signer, nonce }: any, i: number) => ({
      signer,
      nonce,
      nonceAccount: i === 0 ? { address: nonceAccount, nonce: nonceAccountNonce } : undefined,
    })),
    feePayer,
    instructions: [createWithdrawInstruction(ed25519.address, feePayer, 1_000n)],
    validUntil,
  });
  expect(hex(digest)).toBe(fixture.digest);
  const transaction = finish(listed.map((s: any) => bytes(s.json.signature)));
  const [advance, passthrough] = transaction.slice(-2);
  expect(transaction.slice(0, -2).map(json)).toEqual(fixture.verifies);
  expect(json(advance)).toEqual(fixture.advance);
  expect(json(passthrough)).toEqual(fixture.passthrough);

  for (const { signer, nonce, json } of listed) {
    const [vector, bump] = findVectorPda(signer.verifier, signer.identity);
    expect(vector.toBase58()).toBe(json.vector);
    expect(bump).toBe(json.bump);
    expect(findSystemPda(vector)[0].toBase58()).toBe(json.systemPda);
    const alone = prepare({ signers: [{ signer, nonce }], feePayer, instructions: [], after: [passthrough] });
    expect(hex(alone.digest)).toBe(json.aloneDigest);
  }
});
