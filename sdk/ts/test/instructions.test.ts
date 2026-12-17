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
  vector,
  verifierKey,
  type Approval,
  type SigningApproval,
} from "../src/index.js";
import { MAX_PASSTHROUGH_SIGNERS } from "../src/execute.js";
import { MAX_PERMITTED_DATA_INCREASE } from "../src/key.js";
import { ED25519, ED25519_SIGNATURE_LEN, ed25519 } from "../src/schemes/ed25519.js";
import { EIP191, EIP191_SIGNATURE_LEN } from "../src/schemes/eip191.js";
import {
  FALCON512_IDENTITY_LEN,
  FALCON512_PUBLIC_KEY_LEN,
  FALCON512_SIGNATURE_LEN,
  FALCON512,
  falcon512 as falcon512Key,
} from "../src/schemes/falcon512.js";
import { falcon512 as nobleFalcon512 } from "@noble/post-quantum/falcon.js";
import { MLDSA44_IDENTITY_LEN, MLDSA44_SIGNATURE_LEN, MLDSA44 } from "../src/schemes/mldsa44.js";
import { SECP256K1, SECP256K1_SIGNATURE_LEN } from "../src/schemes/secp256k1.js";
import { WINTERNITZ, winternitz as winternitzKey } from "../src/schemes/winternitz.js";
import { XMSS_LEAVES, XMSS_PUBLIC_KEY_LEN, XMSS, xmss as xmssKey } from "../src/schemes/xmss.js";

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
  const winternitz = winternitzKey(new Uint8Array(41));
  const xmss = xmssKey(new Uint8Array(XMSS_PUBLIC_KEY_LEN));
  expect({
    headerLen: VECTOR_HEADER_LEN,
    nonceAccountLen: NONCE_ACCOUNT_LEN,
    maxDataIncrease: MAX_PERMITTED_DATA_INCREASE,
    maxPassthroughSigners: MAX_PASSTHROUGH_SIGNERS,
    mldsa44IdentityLen: MLDSA44_IDENTITY_LEN,
    falcon512PublicKeyLen: FALCON512_PUBLIC_KEY_LEN,
    falcon512IdentityLen: FALCON512_IDENTITY_LEN,
    xmssPublicKeyLen: XMSS_PUBLIC_KEY_LEN,
    xmssLeaves: XMSS_LEAVES,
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
  const signer = vector(ed25519(new Uint8Array(32).fill(7)));
  const nested = new TransactionInstruction({
    programId: address(9),
    keys: [
      { pubkey: signer.address, isSigner: true, isWritable: false },
      { pubkey: address(8), isSigner: true, isWritable: true },
    ],
    data: new Uint8Array(),
  });
  const passthrough = prepare({
    signers: [signer.at(NONCE)],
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
  // A key that rotates names the hash of the next.
  const signer = (name: string, byte: number, signature: Uint8Array | Error, signatureLength = 64) =>
    (nonce: Uint8Array, rotates = false): SigningApproval => ({
      ...vector(
        verifierKey<Uint8Array>({
          verifier: ED25519,
          identity: new Uint8Array(32).fill(byte),
          update: (update) => update,
          signatureLength,
        })
      ).at(nonce, rotates ? address(7).toBytes() : new Uint8Array()),
      sign: () => {
        asked.push(name);
        if (signature instanceof Error) throw signature;
        return signature;
      },
    });
  const once = (nonce = NONCE) => signer("once", 1, new Uint8Array(64))(nonce, true);
  const often = signer("often", 2, new Uint8Array(64));
  const run = (signers: SigningApproval[], more = {}) =>
    execute({ signers, feePayer: address(1), instructions: [], ...more });

  await run([once(), often(NONCE)]);
  expect(asked.splice(0)).toEqual(["often", "once"]);

  await expect(run([once(), signer("refuses", 3, new Error("refused"))(NONCE)])).rejects.toThrow("refused");
  expect(asked.splice(0)).toEqual(["refuses"]);
  // A signature of another length than the digest covers.
  const short = signer("short", 4, new Uint8Array(63))(NONCE);
  await expect(run([once(), short])).rejects.toThrow("signature 1 is 63 bytes");
  expect(asked.splice(0)).toEqual(["short"]);

  const foreign = new TransactionInstruction({ programId: address(9), keys: [], data: new Uint8Array() });
  await expect(run([])).rejects.toThrow("at least one signer");
  await expect(run([once(), once()])).rejects.toThrow("listed twice");
  await expect(run([once(new Uint8Array())])).rejects.toThrow("A nonce is 32 bytes");
  await expect(run([once(new Uint8Array(32))])).rejects.toThrow("not finished");
  await expect(
    run([{ ...once(), nonceAccount: { address: address(5), nonce: new Uint8Array(32) } }])
  ).rejects.toThrow("not finished");
  await expect(run([once()], { validUntil: -1 })).rejects.toThrow("u64");
  await expect(run([once()], { instructions: [foreign] })).rejects.toThrow("as a signer");
  // Too big for a V1 transaction once every signature is in.
  const big = signer("big", 5, new Uint8Array(4096), 4096)(NONCE);
  await expect(run([once(), big])).rejects.toThrow("over the 4096 of a V1 transaction");
  expect(asked).toEqual([]);
});

test("a key or an account that is not one is refused where it comes in", async () => {
  expect(() => ed25519(new Uint8Array(31))).toThrow("32 bytes, got 31");
  const winternitz = vector(winternitzKey(new Uint8Array(41)));
  expect(() => winternitz.at(NONCE, { nextKey: new Uint8Array(40) })).toThrow("41 bytes, got 40");
  expect(() => xmssKey(new Uint8Array(40))).toThrow("41 bytes, got 40");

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

// Run by the Rust SDK too, in `preflight_is_the_fixtures`.
test("what is refused before any key signs is the fixture's", async () => {
  const { feePayer, verifier, cases } = read("fixtures/preflight.json");
  for (const { name, signers, signatureLength, sameAccount, nonce, error } of cases) {
    let signed = 0;
    const approvals = Array.from({ length: signers }, (_, i) => ({
      ...vector(
        verifierKey({
          verifier: new PublicKey(verifier),
          identity: new Uint8Array(32).fill(sameAccount ? 1 : i + 1),
          signatureLength,
        })
      ).at(nonce ? Uint8Array.from(Buffer.from(nonce, "hex")) : NONCE),
      sign: () => {
        signed++;
        return new Uint8Array(signatureLength);
      },
    }));
    const run = execute({ signers: approvals, feePayer: new PublicKey(feePayer), instructions: [] });
    if (!error) {
      await expect(run, name).resolves.toBeDefined();
      continue;
    }
    await expect(run, name).rejects.toThrow(new RegExp(error, "i"));
    expect(signed, name).toBe(0);
  }
});

test("what prepare returns does not change with what was passed to it", () => {
  const signer = vector(ed25519(new Uint8Array(32).fill(7)));
  const before = [new TransactionInstruction({ programId: address(9), keys: [], data: new Uint8Array(4) })];
  const signers = [signer.at(NONCE)];
  const prepared = prepare({ signers, feePayer: address(1), instructions: [], before });
  const expected = prepared.finish([new Uint8Array(64)]);
  // Changed while the key signs.
  before[0].data = Buffer.alloc(4000);
  before.push(before[0]);
  signers[0].nonce.fill(1);
  expect(prepared.finish([new Uint8Array(64)])).toEqual(expected);
  // Nor does what it returns share anything with it.
  expected[0].data[0] = 1;
  expect(prepared.finish([new Uint8Array(64)])[0].data[0]).toBe(0);
});

test("an update its verifier refuses is refused before anything signs", () => {
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const winternitz = vector(winternitzKey(publicKey));
  expect(() => winternitz.at(NONCE, { nextKey: publicKey })).toThrow("signs once");
  const xmss = vector(xmssKey(publicKey));
  for (const leaf of [0.5, -1, XMSS_LEAVES]) {
    expect(() => xmss.at(NONCE, { leaf })).toThrow("not one that can sign");
  }
  expect(() => xmss.at(NONCE, { leaf: XMSS_LEAVES - 1 })).not.toThrow();
});

test("a signature that cannot be the key's there is refused before the next key signs", async () => {
  const signed: string[] = [];
  const signer = (name: string, approval: Approval, signature: Uint8Array): SigningApproval => ({
    ...approval,
    sign: () => {
      signed.push(name);
      return signature;
    },
  });
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const once = vector(winternitzKey(publicKey)).at(NONCE, { nextKey: new Uint8Array(41).fill(7) });
  const run = (first: SigningApproval) =>
    execute({
      signers: [first, signer("winternitz", once, new Uint8Array(849))],
      feePayer: address(1),
      instructions: [],
    });
  // Falcon-512: an empty answer, and one that is not the compressed form.
  const falcon = vector(falcon512Key(nobleFalcon512.keygen(new Uint8Array(48)).publicKey)).at(NONCE);
  for (const answer of [new Uint8Array(), new Uint8Array(100)]) {
    await expect(run(signer("falcon", falcon, answer))).rejects.toThrow("Not a compressed Falcon-512 signature");
  }
  // XMSS: signed at leaf 8, for an approval of leaf 7.
  const xmss = vector(xmssKey(publicKey)).at(NONCE, { leaf: 7 });
  const at8 = Uint8Array.of(0, 0, 0, 8, ...new Uint8Array(1033));
  await expect(run(signer("xmss", xmss, at8))).rejects.toThrow("another leaf");
  expect(signed).toEqual(["falcon", "falcon", "xmss"]);
});

test("a key keeps its own copy of the public key", async () => {
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const key = winternitzKey(publicKey);
  const approval = { ...vector(key).at(NONCE, { nextKey: new Uint8Array(41).fill(7) }), sign: () => new Uint8Array(849) };
  const prepared = prepare({ signers: [approval], feePayer: address(1), instructions: [] });
  publicKey.fill(0);
  const [verify] = prepared.finish([new Uint8Array(849)]);
  expect(Array.from(verify.data.subarray(34, 75))).toEqual(Array.from({ length: 41 }, (_, i) => i));
});
