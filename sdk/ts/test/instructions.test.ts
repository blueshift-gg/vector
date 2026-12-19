import { expect, test } from "vitest";
import { Connection, Keypair, PublicKey, SYSVAR_CLOCK_PUBKEY, SystemProgram, TransactionInstruction } from "@solana/web3.js";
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
  signed,
  vector,
  verifierKey,
  type Approval,
  type SigningApproval,
} from "../src/index.js";
import { MAX_PASSTHROUGH_SIGNERS, RESERVED } from "../src/execute.js";
import { MAX_PERMITTED_DATA_INCREASE } from "../src/key.js";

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

// Pinned by the Rust test `a_one_time_key_is_not_spent_on_a_transaction_that_fails_to_build`, against
// solana-sdk-ids.
test("the SDK's reserved accounts are agave's", () => {
  expect([...RESERVED]).toEqual(read("fixtures/reserved.json"));
});

// Pinned by the Rust test `the_program_fixture_is_the_programs`.
test("the SDK's lengths are the program's", () => {
  expect({
    headerLen: VECTOR_HEADER_LEN,
    nonceAccountLen: NONCE_ACCOUNT_LEN,
    maxDataIncrease: MAX_PERMITTED_DATA_INCREASE,
    maxPassthroughSigners: MAX_PASSTHROUGH_SIGNERS,
  }).toEqual(read("fixtures/program.json"));
});

const address = (byte: number) => new PublicKey(new Uint8Array(32).fill(byte));
const NONCE = new Uint8Array(32).fill(0xff);
/** The key of a verifier that this file names by address only: none runs here. */
const key = (byte: number) =>
  verifierKey({ verifier: address(9), identity: new Uint8Array(32).fill(byte), signatureLength: 64 });

test("an instruction keeps the signers that are not vector accounts", async () => {
  const signer = vector(key(7));
  const outer = (await Keypair.generate()).publicKey;
  const nested = new TransactionInstruction({
    programId: address(9),
    keys: [
      { pubkey: signer.address, isSigner: true, isWritable: false },
      { pubkey: outer, isSigner: true, isWritable: true },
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
    { pubkey: outer, isSigner: true, isWritable: true },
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
          verifier: address(9),
          identity: new Uint8Array(32).fill(byte),
          stateLength: rotates ? 32 : 0,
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
  // A program the transaction runs, asked writable.
  const writable = new TransactionInstruction({
    programId: address(9),
    keys: [{ pubkey: address(9), isSigner: false, isWritable: true }],
    data: new Uint8Array(),
  });
  await expect(run([once()], { after: [writable] })).rejects.toThrow("never writable");
  // Unless the upgradeable loader is in the transaction: then it stays writable.
  const loader = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");
  const upgradeable = new TransactionInstruction({
    ...writable,
    keys: [...writable.keys, { pubkey: loader, isSigner: false, isWritable: false }],
  });
  prepare({ signers: [once()], feePayer: address(1), instructions: [], after: [upgradeable] });
  // A sysvar or a builtin program, asked writable.
  for (const reserved of [loader, SYSVAR_CLOCK_PUBKEY, SystemProgram.programId]) {
    const after = new TransactionInstruction({
      programId: address(9),
      keys: [{ pubkey: reserved, isSigner: false, isWritable: true }],
      data: new Uint8Array(),
    });
    await expect(run([once()], { after: [after] })).rejects.toThrow("never writable");
  }
  // A nonce account for two signers, or that is another signer's vector account.
  const over = (signer: SigningApproval, address: PublicKey) => ({ ...signer, nonceAccount: { address, nonce: NONCE } });
  await expect(run([over(once(), address(5)), over(often(NONCE), address(5))])).rejects.toThrow("listed twice");
  await expect(run([over(once(), often(NONCE).address), often(NONCE)])).rejects.toThrow("listed twice");
  // An address off the curve, which no key signs a transaction for, as the fee payer or a signer of an
  // instruction before or after: a vector or system address, which signs only in the Passthrough, or
  // another PDA.
  const signs = (pubkey: PublicKey) =>
    new TransactionInstruction({ programId: address(9), keys: [{ pubkey, isSigner: true, isWritable: false }], data: new Uint8Array() });
  const [pda] = await PublicKey.findProgramAddress([], address(9));
  for (const [pubkey, error] of [
    [once().address, "Passthrough"],
    [once().systemAddress, "Passthrough"],
    [pda, "off the curve"],
  ] as const) {
    await expect(run([once()], { feePayer: pubkey })).rejects.toThrow(error);
    await expect(run([once()], { before: [signs(pubkey)] })).rejects.toThrow(error);
    await expect(run([once()], { after: [signs(pubkey)] })).rejects.toThrow(error);
  }
  // What the accounts run: a signer that is not an acting vector, or its system address, signs the
  // transaction itself.
  for (const pubkey of [often(NONCE).address, pda]) {
    const inner = new TransactionInstruction({
      ...signs(once().address),
      keys: [...signs(once().address).keys, { pubkey, isSigner: true, isWritable: false }],
    });
    await expect(run([once()], { instructions: [inner] })).rejects.toThrow("off the curve");
  }
  await expect(run([once()], { instructions: [foreign] })).rejects.toThrow("as a signer");
  // Too big for a V1 transaction once every signature is in.
  const big = signer("big", 5, new Uint8Array(4096), 4096)(NONCE);
  await expect(run([once(), big])).rejects.toThrow("over the 4096 of a V1 transaction");
  // Small enough, but over the 12 signatures of a V1 transaction.
  const signing = await Promise.all(
    Array.from({ length: 12 }, async () => signs((await Keypair.generate()).publicKey))
  );
  await expect(run([once()], { before: signing })).rejects.toThrow("signatures, over the 12 of a V1 transaction");
  // Or its 64 instructions.
  const empty = new TransactionInstruction({ programId: address(9), keys: [], data: new Uint8Array() });
  await expect(run([once()], { after: Array(63).fill(empty) })).rejects.toThrow("instructions, over the 64 of a V1 transaction");
  // Or its 64 addresses.
  const many = new TransactionInstruction({
    programId: address(9),
    keys: Array.from({ length: 64 }, (_, i) => ({ pubkey: address(100 + i), isSigner: false, isWritable: false })),
    data: new Uint8Array(),
  });
  await expect(run([once()], { after: [many] })).rejects.toThrow("addresses, over the 64 of a V1 transaction");
  // Small enough, but an instruction would start past 64 KiB of the sysvar.
  const wide = new TransactionInstruction({
    programId: address(9),
    keys: Array.from({ length: 64 }, () => ({ pubkey: address(8), isSigner: false, isWritable: false })),
    data: new Uint8Array(),
  });
  await expect(run([once()], { after: Array(32).fill(wide) })).rejects.toThrow("past 64 KiB");
  // The audit's case: nine transfers of 250 accounts each, every one of them the fee payer's.
  const padded = SystemProgram.transfer({ fromPubkey: address(1), toPubkey: address(1), lamports: 0 });
  padded.keys.push(...Array.from({ length: 248 }, () => ({ pubkey: address(1), isSigner: false, isWritable: false })));
  await expect(run([once()], { after: Array(9).fill(padded) })).rejects.toThrow("past 64 KiB");
  expect(asked).toEqual([]);
});

test("an account that is not one is refused where it comes in", async () => {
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
  // An identity length that never ends the plan of `Initialize`s, or is shorter than the identity.
  for (const identityLength of [Infinity, NaN, 10 * 1024 * 1024, 31]) {
    const key = verifierKey({ verifier: address(9), identity: new Uint8Array(32), signatureLength: 64, identityLength });
    expect(() => vector(key).initialize(address(1))).toThrow("identityLength");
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
  const signer = vector(key(7));
  const [feePayer, programId] = [address(1), address(9)];
  const before = [new TransactionInstruction({ programId, keys: [], data: new Uint8Array(4) })];
  const signers = [{ ...signer.at(NONCE), address: new PublicKey(signer.address), systemAddress: new PublicKey(signer.systemAddress) }];
  const prepared = prepare({ signers, feePayer, instructions: [], before });
  const expected = prepared.finish([new Uint8Array(64)]);
  // Changed while the key signs.
  before[0].data = Buffer.alloc(4000);
  before.push(before[0]);
  signers[0].nonce.fill(1);
  expect(prepared.finish([new Uint8Array(64)])).toEqual(expected);
  // A PublicKey holds its bytes in a field anyone can write.
  const bytes = (instructions: TransactionInstruction[]) =>
    instructions.map(({ programId, keys, data }) => [
      programId.toBase58(),
      keys.map(({ pubkey, isSigner, isWritable }) => [pubkey.toBase58(), isSigner, isWritable]),
      Array.from(data),
    ]);
  const assembled = bytes(prepared.finish([new Uint8Array(64)]));
  for (const key of [feePayer, programId, signers[0].address, signers[0].systemAddress]) {
    (key as unknown as { _publicKeyBytes: Uint8Array })._publicKeyBytes.fill(7);
  }
  expect(bytes(prepared.finish([new Uint8Array(64)]))).toEqual(assembled);
  // Nor does what it returns share anything with it.
  expected[0].data[0] = 1;
  expect(prepared.finish([new Uint8Array(64)])[0].data[0]).toBe(0);
});

test("a key that writes over the digest it is given changes no other key's message", () => {
  const scribbles = verifierKey({
    ...key(6),
    message: (digest) => {
      const message = signed(digest);
      digest.fill(0);
      return message;
    },
  });
  const prepared = prepare({
    signers: [vector(scribbles).at(NONCE), vector(key(7)).at(NONCE)],
    feePayer: address(1),
    instructions: [],
  });
  expect(prepared.messages).toEqual([signed(prepared.digest), signed(prepared.digest)]);
  const verifies = prepared.finish([new Uint8Array(64), new Uint8Array(64)]).slice(0, 2);
  for (const verify of verifies) expect(verify.keys[1].pubkey.toBytes()).toEqual(prepared.digest);
});

test("a Verify carries the accounts its key asks for, and the digest covers them", () => {
  const extra = (pubkey: PublicKey) =>
    prepare({
      signers: [vector({ ...key(7), verifyAccounts: [{ pubkey, isSigner: false, isWritable: false }] }).at(NONCE)],
      feePayer: address(1),
      instructions: [],
    });
  const prepared = extra(address(3));
  const [verify] = prepared.finish([new Uint8Array(64)]);
  expect(verify.keys[2]).toEqual({ pubkey: address(3), isSigner: false, isWritable: false });
  expect(verify.keys[1].pubkey.toBytes()).toEqual(prepared.digest);
  expect(extra(address(4)).digest).not.toEqual(prepared.digest);
});

// A key that never changes signs a `Verify` that is the signature alone: its
// account's `state_len` of 0 says there is no update. One that changes
// carries its update behind its length. Pinned by the Rust test
// `a_stateless_verify_is_the_signature_alone`.
test("a stateless Verify is the signature alone, a stateful one leads with its updates", () => {
  const signature = new Uint8Array(64).fill(1);
  const sign = () => signature;
  const feePayer = address(1);

  const [stateless] = prepareVerifies(vector(key(7)).at(NONCE), feePayer, sign);
  expect(stateless.data).toEqual(signature);

  const rotating = verifierKey<Uint8Array>({
    verifier: address(9),
    identity: new Uint8Array(32).fill(6),
    signatureLength: 64,
    stateLength: 4,
    update: (update) => update,
  });
  const [stateful] = prepareVerifies(vector(rotating).at(NONCE, Uint8Array.of(7, 7)), feePayer, sign);
  // One update, at 0, of 2 bytes.
  expect(stateful.data).toEqual(Uint8Array.from([1, 0, 0, 2, 0, 7, 7, ...signature]));

  expect(() =>
    prepareVerifies(vector(rotating).at(NONCE, Uint8Array.of(7, 7, 7, 7, 7)), feePayer, sign)
  ).toThrow("past the key's stateLength of 4");
});

// Pinned by the Rust test `advance_writes_each_update_within_the_state`.
test("a stateful Verify carries any number of updates, each within the state, in order", () => {
  const signature = new Uint8Array(64).fill(1);
  const sign = () => signature;
  const feePayer = address(1);
  const patching = verifierKey<[number, number[]][]>({
    verifier: address(9),
    identity: new Uint8Array(32).fill(6),
    signatureLength: 64,
    stateLength: 8,
    updates: (updates) => updates.map(([offset, bytes]) => ({ offset, bytes: Uint8Array.from(bytes) })),
  });
  const verifies = (updates: [number, number[]][]) =>
    prepareVerifies(vector(patching).at(NONCE, updates), feePayer, sign);

  // Two updates: 2 bytes at 0, 1 at 5.
  const [two] = verifies([
    [0, [7, 7]],
    [5, [9]],
  ]);
  expect(two.data).toEqual(Uint8Array.from([2, 0, 0, 2, 0, 7, 7, 5, 0, 1, 0, 9, ...signature]));
  // None, and one to the very end of the state.
  expect(verifies([])[0].data).toEqual(Uint8Array.from([0, ...signature]));
  expect(verifies([[6, [7, 7]]])[0].data.subarray(0, 7)).toEqual(Uint8Array.of(1, 6, 0, 2, 0, 7, 7));

  // Past the state, over each other, or out of order.
  for (const updates of [
    [[7, [7, 7]]],
    [
      [0, [7, 7]],
      [1, [9]],
    ],
    [
      [5, [9]],
      [0, [7]],
    ],
  ] as [number, number[]][][]) {
    expect(() => verifies(updates)).toThrow("out of order or over each other");
  }

  // A key that never changes takes none.
  const fixed = verifierKey<[number, number[]][]>({
    verifier: address(9),
    identity: new Uint8Array(32).fill(5),
    signatureLength: 64,
    updates: (updates) => updates.map(([offset, bytes]) => ({ offset, bytes: Uint8Array.from(bytes) })),
  });
  expect(() =>
    prepareVerifies(vector(fixed).at(NONCE, [[0, [7]]]), feePayer, sign)
  ).toThrow("never changes takes no update");
});

/** The `Verify`s of a transaction `approval` signs alone, with `sign`. */
function prepareVerifies(approval: Approval, feePayer: PublicKey, sign: () => Uint8Array) {
  const prepared = prepare({ signers: [approval], feePayer, instructions: [] });
  return prepared.finish(prepared.messages.map(sign)).slice(0, 1);
}
