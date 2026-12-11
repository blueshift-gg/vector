/**
 * Offline verification of whole transactions — NO validator: several signers
 * in one `advance`, signers over nonce accounts, `validUntil`, and a
 * transaction round-tripped through its wire format.
 */
import { describe, expect, test } from "vitest";
import { Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction } from "@solana/web3.js";
import { ed25519 } from "@noble/curves/ed25519.js";

import {
  AdvanceSigner,
  ED25519,
  SECP256K1,
  VectorError,
  advanceMessage,
  createV1Transaction,
  createAdvanceInstructions,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  ed25519Identity,
  findVectorPda,
  secp256k1CompressedPubkey,
  signMessageSecp256k1,
  signAdvanceInstructionsEd25519,
  signed,
  signedNonce,
  verifyAdvanceTransaction,
  type NonceAccountState,
  type VectorState,
} from "../src/index.js";
import { verifyAdvanceSignature } from "./helpers.js";

const ED_KEY = new Uint8Array(32).fill(0x42);
const SECP_KEY = new Uint8Array(32).fill(0x43);
const ED_IDENTITY = ed25519Identity(ED_KEY);
const SECP_IDENTITY = secp256k1CompressedPubkey(SECP_KEY);
const [ED_VECTOR] = findVectorPda(ED25519, ED_IDENTITY);
const [SECP_VECTOR] = findVectorPda(SECP256K1, SECP_IDENTITY);
const RECEIVER = new PublicKey(new Uint8Array(32).fill(9));
const NONCE_ACCOUNT = new PublicKey(new Uint8Array(32).fill(0x70));

const ED_NONCE = new Uint8Array(32).fill(1);
const SECP_NONCE = new Uint8Array(32).fill(2);
const NONCE_ACCOUNT_NONCE = new Uint8Array(32).fill(3);

const vectors: VectorState[] = [
  { scheme: ED25519, identity: ED_IDENTITY, nonce: ED_NONCE },
  { scheme: SECP256K1, identity: SECP_IDENTITY, nonce: SECP_NONCE },
];
const nonceAccounts: NonceAccountState[] = [
  { address: NONCE_ACCOUNT, nonce: NONCE_ACCOUNT_NONCE, vector: ED_VECTOR },
];

/** What each scheme's key signs for a message, as the program verifies it. */
const signers = {
  ed25519: (message: Uint8Array) => ed25519.sign(signed(message), ED_KEY),
  secp256k1: (message: Uint8Array) => signMessageSecp256k1(SECP_KEY, message),
};

/** A passthrough acting as both vectors, then a withdraw each. */
function post() {
  return [
    createPassthroughInstruction(
      [
        { scheme: ED25519, identity: ED_IDENTITY },
        { scheme: SECP256K1, identity: SECP_IDENTITY },
      ],
      [
        createWithdrawSubinstruction(ED25519, ED_IDENTITY, RECEIVER, 1n),
        createWithdrawSubinstruction(SECP256K1, SECP_IDENTITY, RECEIVER, 2n),
      ]
    ),
  ];
}

/**
 * An advance of an Ed25519 and a secp256k1 signer, signed, behind the
 * `Verify` of each. `edNonce` is what the Ed25519 signer signs over,
 * the nonce account's if it lists one.
 */
function twoSigners(options: { nonceAccount?: PublicKey; validUntil?: bigint; edNonce?: Uint8Array } = {}) {
  const edNonce =
    options.edNonce ?? (options.nonceAccount ? signedNonce(NONCE_ACCOUNT_NONCE, ED_NONCE) : ED_NONCE);
  const listed = [
    { scheme: ED25519, identity: ED_IDENTITY, nonceAccount: options.nonceAccount, nonce: edNonce },
    { scheme: SECP256K1, identity: SECP_IDENTITY, nonce: SECP_NONCE },
  ];
  const instructions = post();
  const message = advanceMessage(listed, [], instructions, undefined, options.validUntil);
  const transaction = [
    ...createAdvanceInstructions(message, [
        { ...listed[0], signature: signers.ed25519(message) },
        { ...listed[1], signature: signers.secp256k1(message) },
      ],
      options.validUntil
    ),
    ...instructions,
  ];
  return { transaction, message, instructions };
}

describe("an advance of several signers", () => {
  test("every signature verifies over the one message, every signer's next nonce", () => {
    const { transaction, message } = twoSigners();
    const result = verifyAdvanceTransaction({ transaction, vectors });
    expect(result.ok).toBe(true);
    expect(result.advanceIndex).toBe(2);
    expect(result.signers.map((s) => s.vector.toBase58())).toEqual([
      ED_VECTOR.toBase58(),
      SECP_VECTOR.toBase58(),
    ]);
    expect(result.message).toEqual(message);
    expect(transaction.slice(0, 2).map((verify) => verify.keys[1].pubkey.toBytes())).toEqual([message, message]);
    expect(result.signers[0].moves.equals(ED_VECTOR)).toBe(true);
    expect(result.signers.every((s) => s.validUntil === undefined)).toBe(true);
  });

  test("a change to the transaction fails every signer", () => {
    const { transaction } = twoSigners();
    // The last byte of the passthrough's data is in the withdraw's amount.
    const changed = transaction[3].data.slice();
    changed[changed.length - 1] ^= 1;
    transaction[3].data = changed;
    const result = verifyAdvanceTransaction({ transaction, vectors });
    expect(result.ok).toBe(false);
    expect(result.signers.map((s) => s.ok)).toEqual([false, false]);
  });

  test("one wrong signature is that signer's alone", () => {
    const { transaction } = twoSigners();
    const data = transaction[1].data.slice();
    data[data.length - 1] ^= 1;
    transaction[1].data = data;
    const result = verifyAdvanceTransaction({ transaction, vectors });
    expect(result.signers.map((s) => s.ok)).toEqual([true, false]);
    expect(result.signers[1].error?.name).toBe("SignatureVerificationError");
    expect(result.ok).toBe(false);
  });

  // The message takes in every signer's nonce.
  test("one signer's nonce moving voids every signature", () => {
    const { transaction } = twoSigners();
    const moved = vectors.map((v, i) => (i === 1 ? { ...v, nonce: new Uint8Array(32).fill(9) } : v));
    const result = verifyAdvanceTransaction({ transaction, vectors: moved });
    expect(result.signers.map((s) => s.ok)).toEqual([false, false]);
  });

  // The message covers a Verify's next key: with one put in, the message is another.
  test("a next key put in a Verify after signing voids every signature", () => {
    const { transaction } = twoSigners();
    transaction[0].data = Uint8Array.of(1, ...new Uint8Array(32).fill(7), ...transaction[0].data.subarray(1));
    const result = verifyAdvanceTransaction({ transaction, vectors });
    expect(result.signers.map((s) => s.ok)).toEqual([false, false]);
  });

  test("an account listed twice is refused", () => {
    const listed = [
      { scheme: ED25519, identity: ED_IDENTITY, nonce: ED_NONCE },
      { scheme: ED25519, identity: ED_IDENTITY, nonce: ED_NONCE },
    ];
    const message = advanceMessage(listed, [], []);
    const signature = signers.ed25519(message);
    const transaction = createAdvanceInstructions(message, [
      { ...listed[0], signature },
      { ...listed[1], signature },
    ]);
    const result = verifyAdvanceTransaction({ transaction, vectors });
    expect(result.signers.map((s) => s.error)).toEqual(
      listed.map(() => expect.objectContaining({ code: VectorError.ListedTwice }))
    );
  });

  test("a transaction with no advance, data left over or a Verify missing is malformed", () => {
    expect(() => verifyAdvanceTransaction({ transaction: post(), vectors })).toThrow(/no advance/);
    const { transaction } = twoSigners();
    transaction[2].data = Uint8Array.of(...transaction[2].data, 0);
    expect(() => verifyAdvanceTransaction({ transaction, vectors })).toThrow(/discriminator and validUntil/);
    expect(() =>
      verifyAdvanceTransaction({ transaction: twoSigners().transaction.slice(1), vectors })
    ).toThrow(/fewer instructions/);
    const swapped = twoSigners().transaction;
    [swapped[0], swapped[1]] = [swapped[1], swapped[0]];
    expect(() => verifyAdvanceTransaction({ transaction: swapped, vectors })).toThrow(/not the Verify/);
    expect(() =>
      verifyAdvanceTransaction({ transaction: twoSigners().transaction, vectors: vectors.slice(0, 1) })
    ).toThrow(/neither a known vector/);
  });
});

describe("a signer over a nonce account", () => {
  test("signs over the nonce account's nonce and the vector's, and moves only the former", () => {
    const { transaction, message } = twoSigners({ nonceAccount: NONCE_ACCOUNT });
    const result = verifyAdvanceTransaction({ transaction, vectors, nonceAccounts });
    expect(result.ok).toBe(true);
    expect(result.signers[0].nonceAccount?.equals(NONCE_ACCOUNT)).toBe(true);
    expect(result.signers[0].moves.equals(NONCE_ACCOUNT)).toBe(true);
    expect(result.message).toEqual(message);
    expect(result.signers[1].moves.equals(SECP_VECTOR)).toBe(true);
  });

  // The message takes in the nonce signed over, so it is another one.
  test("a signature over the vector's own nonce is not one over the nonce account's", () => {
    const { transaction } = twoSigners({ nonceAccount: NONCE_ACCOUNT, edNonce: ED_NONCE });
    const result = verifyAdvanceTransaction({ transaction, vectors, nonceAccounts });
    expect(result.signers.map((s) => s.ok)).toEqual([false, false]);
  });

  test("a signature over a nonce account is not one over the vector's own nonce", () => {
    const { transaction } = twoSigners({ edNonce: signedNonce(NONCE_ACCOUNT_NONCE, ED_NONCE) });
    const result = verifyAdvanceTransaction({ transaction, vectors, nonceAccounts });
    expect(result.signers.map((s) => s.ok)).toEqual([false, false]);
  });

  // Nobody signs a Verify's accounts: the advance takes it only on its
  // signer's account and this transaction's message. Any after those are
  // its verifier's own.
  test("a Verify naming another message is refused, and an account after it changes nothing", () => {
    const oks = (change: (keys: TransactionInstruction["keys"]) => void) => {
      const { transaction } = twoSigners({ nonceAccount: NONCE_ACCOUNT });
      change(transaction[0].keys);
      return verifyAdvanceTransaction({ transaction, vectors, nonceAccounts }).signers.map((s) => s.ok);
    };
    const meta = { pubkey: RECEIVER, isSigner: false, isWritable: false };
    expect(oks((keys) => (keys[1] = meta))).toEqual([false, true]);
    expect(oks((keys) => (keys[1] = { ...keys[1], isWritable: true }))).toEqual([false, true]);
    expect(oks((keys) => keys.push(meta))).toEqual([true, true]);
  });

  test("moving the vector's own nonce voids it", () => {
    const { transaction } = twoSigners({ nonceAccount: NONCE_ACCOUNT });
    const moved = vectors.map((v, i) => (i === 0 ? { ...v, nonce: new Uint8Array(32).fill(8) } : v));
    expect(verifyAdvanceTransaction({ transaction, vectors: moved, nonceAccounts }).signers[0].ok).toBe(false);
  });

  test("a nonce account of another vector is refused", () => {
    const { transaction } = twoSigners({ nonceAccount: NONCE_ACCOUNT });
    expect(() =>
      verifyAdvanceTransaction({
        transaction,
        vectors,
        nonceAccounts: [{ ...nonceAccounts[0], vector: SECP_VECTOR }],
      })
    ).toThrow(/neither a known vector/);
  });

  test("verifyAdvanceSignature takes the pair of nonces for one signer", () => {
    const signer: AdvanceSigner = { scheme: ED25519, identity: ED_IDENTITY, nonceAccount: NONCE_ACCOUNT };
    const instructions = post().slice(0, 0);
    const over = signedNonce(NONCE_ACCOUNT_NONCE, ED_NONCE);
    const message = advanceMessage([{ ...signer, nonce: over }], [], instructions);
    const signature = signers.ed25519(message);
    const nonce = { account: NONCE_ACCOUNT_NONCE, vector: ED_NONCE };
    expect(verifyAdvanceSignature(signer, nonce, [], instructions, signature)).toEqual(message);
    expect(() =>
      verifyAdvanceSignature(signer, ED_NONCE, [], instructions, signature)
    ).toThrow(/does not verify/);
  });
});

describe("validUntil", () => {
  test("is in the message and in the data", () => {
    const base = advanceMessage([{ scheme: ED25519, identity: ED_IDENTITY, nonce: ED_NONCE }], [], []);
    const never = advanceMessage([{ scheme: ED25519, identity: ED_IDENTITY, nonce: ED_NONCE }], [], [], undefined, 0xffff_ffff_ffff_ffffn);
    const until = advanceMessage([{ scheme: ED25519, identity: ED_IDENTITY, nonce: ED_NONCE }], [], [], undefined, 1000);
    expect(never).toEqual(base);
    expect(until).not.toEqual(base);

    const [verify, advance] = signAdvanceInstructionsEd25519(ED_KEY, ED_NONCE, [], [], undefined, 1000);
    expect(Array.from(advance.data.subarray(1))).toEqual([0xe8, 3, 0, 0, 0, 0, 0, 0]);

    // The signature verifies with the `validUntil` it was made with, and no other.
    const signer = { scheme: ED25519, identity: ED_IDENTITY };
    const signature = verify.data.subarray(1);
    expect(verifyAdvanceSignature(signer, ED_NONCE, [], [], signature, undefined, 1000)).toEqual(until);
    expect(() => verifyAdvanceSignature(signer, ED_NONCE, [], [], signature, undefined, 1001)).toThrow();
    expect(() => verifyAdvanceSignature(signer, ED_NONCE, [], [], signature)).toThrow();
    expect(() => signAdvanceInstructionsEd25519(ED_KEY, ED_NONCE, [], [], undefined, -1)).toThrow();
    expect(() => signAdvanceInstructionsEd25519(ED_KEY, ED_NONCE, [], [], undefined, 1n << 64n)).toThrow();
  });

  test("the transaction expires after its slot, for every signer, and no one can extend it", () => {
    const { transaction } = twoSigners({ validUntil: 100n });
    expect(verifyAdvanceTransaction({ transaction, vectors, slot: 100 }).ok).toBe(true);
    const late = verifyAdvanceTransaction({ transaction, vectors, slot: 101 });
    expect(late.signers.map((s) => s.ok)).toEqual([false, false]);
    expect(late.signers[0].error?.name).toBe("ExpiredError");
    expect(late.signers.every((s) => s.validUntil === 100n)).toBe(true);

    // The data's `validUntil` is in the message every signer signed: raising
    // it voids both signatures, not one.
    const raised = transaction[2].data.slice();
    raised[1] = 0xff;
    transaction[2].data = raised;
    expect(verifyAdvanceTransaction({ transaction, vectors }).signers.map((s) => s.ok)).toEqual([
      false,
      false,
    ]);
  });
});

describe("an assembled Transaction", () => {
  test("verifies from its wire bytes, fee payer and all", async () => {
    // V1 by default: the same advance, any limits, as an object and as bytes.
    const feePayer = await Keypair.generate();
    const listed = [{ scheme: ED25519, identity: ED_IDENTITY, nonce: ED_NONCE }];
    // The fee payer is also an account of an instruction: its flags are in the message.
    const transfer = SystemProgram.transfer({
      fromPubkey: feePayer.publicKey,
      toPubkey: RECEIVER,
      lamports: 5,
    });
    const instructions = [...post().slice(0, 0), transfer];
    const message = advanceMessage(listed, [], instructions, feePayer.publicKey);
    const advance = createAdvanceInstructions(message, [
      { ...listed[0], signature: signers.ed25519(message) },
    ]);

    const blockhash = new PublicKey(new Uint8Array(32).fill(5)).toBase58();
    for (const limits of [undefined, { computeUnitLimit: 300_000, priorityFeeLamports: 10_000n }]) {
      const v1 = createV1Transaction({
        feePayer: feePayer.publicKey,
        instructions: [...advance, ...instructions],
        recentBlockhash: blockhash,
        limits,
      });
      expect(v1.version).toBe(1);
      // The limits are not instructions: no signer signed them.
      expect(verifyAdvanceTransaction({ transaction: v1, vectors }).ok).toBe(true);
      expect(verifyAdvanceTransaction({ transaction: v1.serialize(), vectors }).ok).toBe(true);
    }

    // A legacy transaction too.
    const tx = new Transaction({ feePayer: feePayer.publicKey }).add(...advance, ...instructions);
    tx.recentBlockhash = new PublicKey(new Uint8Array(32).fill(5)).toBase58() as never;
    const bytes = await tx.serialize({ requireAllSignatures: false, verifySignatures: false });

    expect(verifyAdvanceTransaction({ transaction: bytes, vectors }).ok).toBe(true);
    expect(verifyAdvanceTransaction({ transaction: tx, vectors }).ok).toBe(true);
    // Instructions alone, with no fee payer given, have the same flags here:
    // the transfer already names the fee payer as a writable signer.
    expect(verifyAdvanceTransaction({ transaction: tx.instructions, vectors }).ok).toBe(true);
  });
});
