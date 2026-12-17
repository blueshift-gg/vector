import { expect, test } from "vitest";
import { Connection, PublicKey, TransactionInstruction } from "@solana/web3.js";
import { readFileSync } from "fs";
import {
  NONCE_ACCOUNT_LEN,
  PROGRAM_ID,
  VECTOR_HEADER_LEN,
  VectorError,
  VectorInstruction,
  createInitializeNonceInstruction,
  createWithdrawInstruction,
  execute,
  fetchVectorAccount,
  prepare,
  vectorSigner,
} from "../src/index.js";
import { MAX_PASSTHROUGH_SIGNERS } from "../src/execute.js";
import { MAX_PERMITTED_DATA_INCREASE } from "../src/signer.js";
import { ED25519, ED25519_SIGNATURE_LEN, ed25519Signer } from "../src/schemes/ed25519.js";
import { EIP191, EIP191_SIGNATURE_LEN } from "../src/schemes/eip191.js";
import {
  FALCON512_IDENTITY_LEN,
  FALCON512_PUBLIC_KEY_LEN,
  FALCON512_SIGNATURE_LEN,
  FALCON512,
} from "../src/schemes/falcon512.js";
import { MLDSA44_IDENTITY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA44 } from "../src/schemes/mldsa44.js";
import { SECP256K1, SECP256K1_SIGNATURE_LEN } from "../src/schemes/secp256k1.js";
import { WINTERNITZ, winternitzSigner } from "../src/schemes/winternitz.js";
import { XMSS_PUBLIC_KEY_LEN, XMSS, xmssSigner } from "../src/schemes/xmss.js";

const read = (path: string) =>
  JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));

test("the SDK's address, instructions and errors are the IDL's", () => {
  const { program } = read("idl.json");
  const named = (entries: [string, number][]) =>
    Object.fromEntries(entries.map(([name, code]) => [name[0].toUpperCase() + name.slice(1), code]));
  const numbers = (values: object) =>
    Object.fromEntries(Object.entries(values).filter(([, code]) => typeof code === "number"));
  expect(PROGRAM_ID.toBase58()).toBe(program.publicKey);
  expect(numbers(VectorInstruction)).toEqual(
    named(program.instructions.map((ix: any) => [ix.name, ix.arguments[0].defaultValue.number]))
  );
  expect(numbers(VectorError)).toEqual(named(program.errors.map((e: any) => [e.name, e.code])));
});

// Pinned by the Rust test `the_program_fixture_is_the_programs`.
test("the SDK's lengths and verifiers are the program's", () => {
  const sign = () => new Uint8Array();
  const winternitz = winternitzSigner(new Uint8Array(41), new Uint8Array(41), sign);
  const xmss = xmssSigner(new Uint8Array(XMSS_PUBLIC_KEY_LEN), 0, sign);
  expect({
    headerLen: VECTOR_HEADER_LEN,
    nonceAccountLen: NONCE_ACCOUNT_LEN,
    maxDataIncrease: MAX_PERMITTED_DATA_INCREASE,
    maxPassthroughSigners: MAX_PASSTHROUGH_SIGNERS,
    mldsa44IdentityLen: MLDSA44_IDENTITY_LEN,
    falcon512PublicKeyLen: FALCON512_PUBLIC_KEY_LEN,
    falcon512IdentityLen: FALCON512_IDENTITY_LEN,
    xmssPublicKeyLen: XMSS_PUBLIC_KEY_LEN,
    ed25519SignatureLen: ED25519_SIGNATURE_LEN,
    mldsa44SignatureLen: MLDSA44_SIGNATURE_LEN,
    falcon512SignatureLen: FALCON512_SIGNATURE_LEN,
    secp256k1SignatureLen: SECP256K1_SIGNATURE_LEN,
    eip191SignatureLen: EIP191_SIGNATURE_LEN,
    // What a `Verify` of a key that rotates carries after its update: the key
    // the identity commits to (Winternitz), then the signature.
    winternitzSignatureLen: winternitz.signatureLength,
    xmssSignatureLen: xmss.signatureLength,
    // How many bytes of the identity an update writes.
    winternitzMutableLen: winternitz.mutableLength,
    xmssMutableLen: xmss.mutableLength,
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
  }).toEqual(read("fixtures/program.json"));
});

const address = (byte: number) => new PublicKey(new Uint8Array(32).fill(byte));
const NONCE = new Uint8Array(32).fill(0xff);

test("an instruction keeps the signers that are not vector accounts", () => {
  const signer = ed25519Signer(new Uint8Array(32).fill(7), () => new Uint8Array(64));
  const nested = new TransactionInstruction({
    programId: address(9),
    keys: [
      { pubkey: signer.address, isSigner: true, isWritable: false },
      { pubkey: address(8), isSigner: true, isWritable: true },
    ],
    data: new Uint8Array(),
  });
  const passthrough = prepare({
    signers: [{ signer, nonce: NONCE }],
    feePayer: address(1),
    instructions: [nested],
  })
    .finish([new Uint8Array(64)])
    .at(-1)!;
  expect(passthrough.keys.slice(3)).toEqual([
    { pubkey: signer.address, isSigner: false, isWritable: false },
    { pubkey: address(8), isSigner: true, isWritable: true },
  ]);
  // Two accounts, both signing (indices 0 and 1), and no data.
  expect(Array.from(passthrough.data.slice(4))).toEqual([2, 2, 0, 1, 0, 0]);
  expect(nested.keys.every((meta) => meta.isSigner)).toBe(true);
});

test("a one-time key signs last, and nothing that does not check out", async () => {
  const asked: string[] = [];
  const signer = (name: string, byte: number, rotates = false, refuses = false) =>
    vectorSigner({
      verifier: ED25519,
      identity: new Uint8Array(32).fill(byte),
      // A key that rotates names the hash of the next.
      update: rotates ? address(7).toBytes() : undefined,
      signatureLength: 64,
      sign: () => {
        asked.push(name);
        if (refuses) throw new Error("refused");
        return new Uint8Array(64);
      },
    });
  const once = signer("once", 1, true);
  const often = signer("often", 2);
  const run = (signers: Parameters<typeof execute>[0]["signers"], more = {}) =>
    execute({ signers, feePayer: address(1), instructions: [], ...more });

  await run([once, often].map((signer) => ({ signer, nonce: NONCE })));
  expect(asked.splice(0)).toEqual(["often", "once"]);

  const refuses = signer("refuses", 3, false, true);
  await expect(run([once, refuses].map((signer) => ({ signer, nonce: NONCE })))).rejects.toThrow("refused");
  expect(asked.splice(0)).toEqual(["refuses"]);

  const good = { signer: once, nonce: NONCE };
  const foreign = new TransactionInstruction({ programId: address(9), keys: [], data: new Uint8Array() });
  await expect(run([])).rejects.toThrow("at least one signer");
  await expect(run([good, good])).rejects.toThrow("listed twice");
  await expect(run([{ signer: once, nonce: new Uint8Array() }])).rejects.toThrow("A nonce is 32 bytes");
  await expect(run([{ signer: once, nonce: new Uint8Array(32) }])).rejects.toThrow("not finished");
  await expect(
    run([{ ...good, nonceAccount: { address: address(5), nonce: new Uint8Array(32) } }])
  ).rejects.toThrow("not finished");
  await expect(run([good], { validUntil: -1 })).rejects.toThrow("u64");
  await expect(run([good], { instructions: [foreign] })).rejects.toThrow("as a signer");
  expect(asked).toEqual([]);
});

test("a key or an account that is not one is refused where it comes in", async () => {
  const sign = () => new Uint8Array(64);
  expect(() => ed25519Signer(new Uint8Array(31), sign)).toThrow("32 bytes, got 31");
  expect(() => winternitzSigner(new Uint8Array(41), new Uint8Array(40), sign)).toThrow("41 bytes, got 40");
  expect(() => xmssSigner(new Uint8Array(40), 0, sign)).toThrow("41 bytes, got 40");

  const holding = (owner: PublicKey, data: Uint8Array) =>
    fetchVectorAccount({ getAccountInfo: async () => ({ owner, data }) } as unknown as Connection, address(1));
  const data = new Uint8Array(VECTOR_HEADER_LEN + 32).fill(9);
  expect((await holding(PROGRAM_ID, data)).bump).toBe(9);
  await expect(holding(address(4), data)).rejects.toThrow("not an account of the Vector program");
  await expect(holding(PROGRAM_ID, data.subarray(0, 72))).rejects.toThrow("too short");
  await expect(holding(PROGRAM_ID, new Uint8Array(VECTOR_HEADER_LEN + 32))).rejects.toThrow("not finished");
});

test("a number that does not fit is refused, not cut to one that does", () => {
  for (const lamports of [-1n, 2n ** 64n + 5n]) {
    expect(() => createWithdrawInstruction(address(1), address(2), lamports)).toThrow("u64");
  }
});

test("the nonce account signs its initialization", () => {
  const init = createInitializeNonceInstruction(address(7), address(8));
  expect(Array.from(init.data)).toEqual([VectorInstruction.InitializeNonce]);
  expect(init.keys[0]).toMatchObject({ isSigner: true, isWritable: true });
});
