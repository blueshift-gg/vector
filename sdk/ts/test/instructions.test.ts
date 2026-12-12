import { expect, test } from "vitest";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { readFileSync } from "fs";
import {
  CLOSE_DISCRIMINATOR,
  CLOSE_NONCE_DISCRIMINATOR,
  INITIALIZE_DISCRIMINATOR,
  INITIALIZE_NONCE_DISCRIMINATOR,
  MAX_PASSTHROUGH_SIGNERS,
  MAX_PERMITTED_DATA_INCREASE,
  createInitializeNonceInstruction,
  createPassthroughInstruction,
  NONCE_ACCOUNT_LEN,
  signedNonce,
  PROGRAM_ID,
  findVectorPda,
  VECTOR_HEADER_LEN,
  VectorError,
} from "../src/index.js";
import { ED25519 } from "../src/schemes/ed25519.js";
import { EIP191 } from "../src/schemes/eip191.js";
import {
  FALCON512_IDENTITY_LEN,
  FALCON512_PUBLIC_KEY_LEN,
  FALCON512_SIGNATURE_LEN,
  FALCON512,
} from "../src/schemes/falcon512.js";
import { MLDSA44_IDENTITY_LEN, MLDSA44 } from "../src/schemes/mldsa44.js";
import { SECP256K1 } from "../src/schemes/secp256k1.js";
import { WINTERNITZ } from "../src/schemes/winternitz.js";
import { XMSS_PUBLIC_KEY_LEN, XMSS } from "../src/schemes/xmss.js";

// The program's numbers, pinned by the Rust test
// `the_program_fixture_is_the_programs`.
test("the SDK's numbers are the program's", () => {
  const fixture = JSON.parse(
    readFileSync(new URL("../../../fixtures/program.json", import.meta.url), "utf8")
  );
  expect({
    programId: PROGRAM_ID.toBase58(),
    headerLen: VECTOR_HEADER_LEN,
    nonceAccountLen: NONCE_ACCOUNT_LEN,
    maxDataIncrease: MAX_PERMITTED_DATA_INCREASE,
    maxPassthroughSigners: MAX_PASSTHROUGH_SIGNERS,
    initializeDiscriminator: INITIALIZE_DISCRIMINATOR,
    closeDiscriminator: CLOSE_DISCRIMINATOR,
    closeNonceDiscriminator: CLOSE_NONCE_DISCRIMINATOR,
    initializeNonceDiscriminator: INITIALIZE_NONCE_DISCRIMINATOR,
    mldsa44IdentityLen: MLDSA44_IDENTITY_LEN,
    falcon512PublicKeyLen: FALCON512_PUBLIC_KEY_LEN,
    falcon512IdentityLen: FALCON512_IDENTITY_LEN,
    falcon512SignatureLen: FALCON512_SIGNATURE_LEN,
    xmssPublicKeyLen: XMSS_PUBLIC_KEY_LEN,
    verifiers: Object.fromEntries(
      Object.entries({
        ed25519: ED25519,
        mldsa44: MLDSA44,
        falcon512: FALCON512,
        secp256k1: SECP256K1,
        eip191: EIP191,
        winternitz: WINTERNITZ,
        xmss: XMSS,
      }).map(([name, verifier]) => [name, verifier.toBase58()])
    ),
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
  const outer = createPassthroughInstruction([{ verifier: ED25519, identity }], [nested]);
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
