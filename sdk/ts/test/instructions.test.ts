import { expect, test } from "vitest";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { readFileSync } from "fs";
import {
  createInitializeMayo2,
  createInitializeNonceInstruction,
  createPassthroughInstruction,
  NONCE_ACCOUNT_LEN,
  signedNonce,
  PROGRAM_ID,
  resumeInitializeMayo2,
  ED25519,
  EIP191,
  FALCON512,
  findVectorPda,
  MAYO2,
  MLDSA44,
  SECP256K1,
  VECTOR_HEADER_LEN,
  VectorError,
  WINTERNITZ,
  XMSS,
} from "../src/index.js";

// The program's numbers, pinned by the Rust test
// `the_program_fixture_is_the_programs`.
test("the SDK's numbers are the program's", () => {
  const fixture = JSON.parse(
    readFileSync(new URL("../../../fixtures/program.json", import.meta.url), "utf8")
  );
  expect({
    headerLen: VECTOR_HEADER_LEN,
    schemes: [ED25519, EIP191, SECP256K1, FALCON512, MLDSA44, WINTERNITZ, XMSS, MAYO2],
    errors: Object.fromEntries(
      Object.entries(VectorError).filter(([, code]) => typeof code === "number")
    ),
  }).toEqual(fixture);
});

test("passthrough preserves external signers", () => {
  const identity = new Uint8Array(32).fill(7);
  const [pda] = findVectorPda(ED25519, identity);
  const cosigner = new PublicKey(new Uint8Array(32).fill(8));
  const nested = new TransactionInstruction({
    programId: new PublicKey(new Uint8Array(32).fill(9)),
    keys: [
      { pubkey: pda, isSigner: true, isWritable: false },
      { pubkey: cosigner, isSigner: true, isWritable: true },
    ],
    data: new Uint8Array(),
  });
  const outer = createPassthroughInstruction(ED25519, identity, [nested]);
  expect(outer.keys.slice(3)).toEqual([
    { pubkey: pda, isSigner: false, isWritable: false },
    { pubkey: cosigner, isSigner: true, isWritable: true },
  ]);
  expect(nested.keys.every((meta) => meta.isSigner)).toBe(true);
});

test("nonce accounts match the program", () => {
  // SHA256([0x11; 32] || [0xff; 32]), as Python's hashlib computes it.
  expect(
    Buffer.from(signedNonce(new Uint8Array(32).fill(0x11), new Uint8Array(32).fill(0xff))).toString("hex")
  ).toBe("95984e1ad523403222d2c8b9c201264f2c144f6fad168d4c29c13073ac603df9");
  expect(NONCE_ACCOUNT_LEN).toBe(72);
  const nonce = new PublicKey(new Uint8Array(32).fill(7));
  const init = createInitializeNonceInstruction(nonce, PROGRAM_ID);
  expect(Array.from(init.data)).toEqual([5]);
  expect(init.keys[0]).toMatchObject({ isSigner: true, isWritable: true });
});

test("mayo2 registration resumes from the account's length", () => {
  const payer = new PublicKey(new Uint8Array(32).fill(3));
  const key = new Uint8Array(MAYO2.identityLen).fill(0x42);
  const left = (length: number) => resumeInitializeMayo2(payer, key, length).flat();
  expect(left(0)).toEqual(createInitializeMayo2(payer, key).flat());
  expect(left(0)).toHaveLength(12);
  expect(left(10_240)).toHaveLength(11);
  expect(resumeInitializeMayo2(payer, key, 4 * 10_240)).toHaveLength(4);
  expect(Array.from(left(11 * 10_240)[0].data)).toEqual([2]);
  expect(left(122_720)).toEqual([]);
});
