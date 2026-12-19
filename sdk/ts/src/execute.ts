/**
 * A transaction that vector accounts sign.
 *
 * In order: any instructions before, a `Verify` for each signer, the
 * `Advance`, a `Passthrough` of what the accounts do, any instructions after.
 * Every key signs all of it, as one 32-byte digest:
 *
 *     transaction = SHA256(the instructions sysvar, but each Verify's digest and signature)
 *     digest      = SHA256(transaction || nonce)   folded over each signer's nonce
 *
 * A `Verify` names the digest and carries a signature over it, so neither
 * can be in what is hashed. The digest becomes the next nonce of every signer.
 *
 * A V1 transaction's limits (compute, heap, loaded data, priority fee) are
 * not instructions, so no key signs them: whoever sends it sets them, and a
 * program the accounts call can see the compute left.
 */
import { PublicKey, SYSVAR_INSTRUCTIONS_PUBKEY, TransactionInstruction } from "@solana/web3.js";

import { PROGRAM_ID, VectorInstruction } from "./account.js";
import { concatBytes, exactly, fits, isZero, sha256, u16, view } from "./bytes.js";
import type { Approval, SignBytes, StateUpdate } from "./key.js";
import { createV1Transaction } from "./transaction.js";

/**
 * Slots a transaction stays valid for by default: about two minutes, longer
 * than the 150 a blockhash lasts.
 */
export const DEFAULT_VALID_SLOTS = 300;

/**
 * An expiry: the current slot, read through `connection`, plus `slots`. Past
 * what a u64 holds, it never expires.
 */
export const validUntil = async (
  connection: { getSlot(): Promise<number | bigint> },
  slots: bigint | number = DEFAULT_VALID_SLOTS
) => {
  const until = BigInt(await connection.getSlot()) + BigInt(slots);
  return until < 2n ** 64n ? until : 2n ** 64n - 1n;
};

/** Most accounts that sign the instructions: the runtime's limit on signers of one call. */
export const MAX_PASSTHROUGH_SIGNERS = 16;

/** Most bytes of a V1 transaction. */
const MAX_TRANSACTION_SIZE = 4096;

/** Most signatures of a V1 transaction. */
const MAX_V1_SIGNATURES = 12;

/** Most instructions of a V1 transaction. */
const MAX_V1_INSTRUCTIONS = 64;

/** Most addresses of a V1 transaction. */
const MAX_V1_ADDRESSES = 64;

/** Most accounts of one instruction that the accounts run. */
const MAX_ACCOUNTS = 64;

const BPF_LOADER_UPGRADEABLE = "BPFLoaderUpgradeab1e11111111111111111111111";

/**
 * The accounts the runtime never write-locks: the sysvars and builtin
 * programs of `RESERVED_ACCOUNTS` in agave-reserved-account-keys 4.3.2, every
 * one of them active: `fixtures/reserved.json`, which the Rust tests check.
 */
export const RESERVED = new Set([
  "AddressLookupTab1e1111111111111111111111111",
  "BPFLoader2111111111111111111111111111111111",
  "BPFLoader1111111111111111111111111111111111",
  BPF_LOADER_UPGRADEABLE,
  "ComputeBudget111111111111111111111111111111",
  "Config1111111111111111111111111111111111111",
  "Ed25519SigVerify111111111111111111111111111",
  "Feature111111111111111111111111111111111111",
  "LoaderV411111111111111111111111111111111111",
  "KeccakSecp256k11111111111111111111111111111",
  "Secp256r1SigVerify1111111111111111111111111",
  "StakeConfig11111111111111111111111111111111",
  "Stake11111111111111111111111111111111111111",
  "11111111111111111111111111111111",
  "Vote111111111111111111111111111111111111111",
  "ZkE1Gama1Proof11111111111111111111111111111",
  "ZkTokenProof1111111111111111111111111111111",
  "SysvarC1ock11111111111111111111111111111111",
  "SysvarEpochRewards1111111111111111111111111",
  "SysvarEpochSchedu1e111111111111111111111111",
  "SysvarFees111111111111111111111111111111111",
  "Sysvar1nstructions1111111111111111111111111",
  "SysvarLastRestartS1ot1111111111111111111111",
  "SysvarRecentB1ockHashes11111111111111111111",
  "SysvarRent111111111111111111111111111111111",
  "SysvarRewards111111111111111111111111111111",
  "SysvarS1otHashes111111111111111111111111111",
  "SysvarS1otHistory11111111111111111111111111",
  "SysvarStakeHistory1111111111111111111111111",
  "NativeLoader1111111111111111111111111111111",
  "Sysvar1111111111111111111111111111111111111",
]);

/**
 * An approval with what signs it, what {@link execute} takes: `sign` is the
 * private key's signature of the bytes it is given ({@link Key.message}), as
 * the key's library returns it.
 */
export type SigningApproval = Approval & { sign: SignBytes };

/** What {@link prepare} takes: {@link ExecuteParams}, but nothing needs to sign. */
export type PrepareParams = Omit<ExecuteParams, "signers"> & { signers: Approval[] };

export interface ExecuteParams {
  signers: SigningApproval[];
  /** Who pays for the transaction. Anyone can. */
  feePayer: PublicKey;
  /** What to run as the signers' accounts. With none, this only moves their nonces. */
  instructions: TransactionInstruction[];
  /** Instructions before the signatures, that no vector account signs. */
  before?: TransactionInstruction[];
  /** Instructions after the accounts have acted, that none of them signs. */
  after?: TransactionInstruction[];
  /**
   * The last slot the transaction may land in: {@link validUntil} reads the
   * current slot and adds {@link DEFAULT_VALID_SLOTS}, or the slots asked. `2n ** 64n - 1n` never expires: a transaction that
   * fails can then be sent again by anyone.
   *
   * One that expires unsent costs a key that changes the signature it made
   * (XMSS: one leaf), whoever withheld it. A key that signs only once must not
   * use a finite expiry.
   */
  validUntil: bigint | number;
}

/** A transaction that waits for its signatures. */
export interface Prepared {
  /** What every key's message covers, and the nonce of every signer once the transaction lands. */
  digest: Uint8Array;
  /** What each signer's private key signs, in their order: `Key.message` of the digest. */
  messages: Uint8Array[];
  /**
   * The transaction's instructions, in the order they were signed: send them
   * as they are. `signatures` are the private keys' signatures of
   * `messages`, in their order. It reads only what `prepare` copied: what
   * was passed to it may change meanwhile.
   */
  finish(signatures: Uint8Array[]): TransactionInstruction[];
}

export interface Executed {
  /** All of the transaction's instructions, in the order they were signed. Send them as they are. */
  instructions: TransactionInstruction[];
  /**
   * What every key's message covers. An `Advance` moves each vector account
   * it lists over its own nonce to it, unless a later instruction of the
   * transaction changes the account again (a `Migrate`, a close); one over a
   * nonce account moves that one instead.
   */
  digest: Uint8Array;
}

/**
 * Run `instructions` as the accounts of `signers`. Every key signs the whole
 * transaction.
 *
 * An account signs each instruction that has its address, or its system
 * address, as a signer. With no instructions this only moves the nonces,
 * which cancels what was signed at them.
 *
 * Nothing is signed unless all of it checks out. Keys that rotate sign last,
 * so a one-time key is not spent on a transaction that a key that never
 * changes then refuses. Another one-time key here, or a signer of the
 * transaction itself, signs after it: one that refuses, never answers, or
 * answers with a signature that does not check out, still spends it (XMSS:
 * one leaf). Sign with a key that changes only beside co-signers you trust to
 * finish.
 */
export async function execute(params: ExecuteParams): Promise<Executed> {
  const signs = params.signers.map(({ sign }) => sign);
  const prepared = prepareWith(params);
  const signatures: Uint8Array[] = [];
  for (const rotating of [false, true]) {
    for (const [i, sign] of signs.entries()) {
      if (prepared.rotates[i] !== rotating) continue;
      // Checked before the next key signs: a one-time key is not spent on a
      // signature that would not go in.
      signatures[i] = prepared.encode(i, await sign(prepared.messages[i]));
    }
  }
  return { instructions: prepared.assemble(signatures), digest: prepared.digest };
}

/**
 * {@link execute} with nothing to run: it only moves the signers' nonces, so
 * whatever was signed at them can no longer land.
 */
export const cancel = (params: Omit<ExecuteParams, "instructions">) => execute({ ...params, instructions: [] });

/**
 * {@link execute} without the signing, for keys that are not all here.
 * Everyone prepares the same transaction, and each key signs its message;
 * whoever has all the signatures finishes it. No approval needs a `sign`.
 */
export function prepare(params: PrepareParams): Prepared {
  const { digest, messages, encode, assemble } = prepareWith(params);
  return {
    digest,
    messages,
    finish(signatures) {
      if (signatures.length !== messages.length) {
        throw new Error("A transaction needs one signature of each signer");
      }
      return assemble(signatures.map((signature, i) => encode(i, signature)));
    },
  };
}

/** The digest and messages, and the two halves of `finish`, which `execute` runs between signatures. */
function prepareWith(params: PrepareParams) {
  // Copies of everything `finish` reads, so that what the caller passed may
  // change while the keys sign.
  const signers = params.signers.map(({ key, address, systemAddress, nonce, update, updates, nonceAccount }) => ({
    key: {
      verifier: key.verifier,
      stateLength: key.stateLength,
      signatureLength: key.signatureLength,
      verifyAccounts: (key.verifyAccounts ?? []).map((meta) => ({ ...meta, pubkey: own(meta.pubkey) })),
      message: key.message.bind(key),
      encode: key.encode.bind(key),
    },
    address: own(address),
    systemAddress: own(systemAddress),
    nonce: Uint8Array.from(nonce),
    update: Uint8Array.from(update),
    updates: updates.map(({ offset, bytes }) => ({ offset, bytes: Uint8Array.from(bytes) })),
    nonceAccount: nonceAccount && { address: own(nonceAccount.address), nonce: Uint8Array.from(nonceAccount.nonce) },
  }));
  const feePayer = own(params.feePayer);
  const [instructions, before, after] = [params.instructions, params.before ?? [], params.after ?? []].map((list) =>
    list.map(copy)
  );
  if (signers.length === 0) throw new Error("A transaction needs at least one signer");
  if (signers.length > MAX_PASSTHROUGH_SIGNERS) {
    throw new Error(`Over ${MAX_PASSTHROUGH_SIGNERS} accounts sign`);
  }
  // Each account once: a vector signs a transaction once, and a nonce account
  // moves one vector's nonce, so the `Advance` refuses one listed for two or
  // as another signer's vector.
  const listed = new Set<string>();
  for (const { address: vector, nonce, nonceAccount } of signers) {
    const address = vector.toBase58();
    for (const account of [address, ...(nonceAccount ? [nonceAccount.address.toBase58()] : [])]) {
      if (listed.has(account)) throw new Error(`${account} is listed twice: it signs a transaction once`);
      listed.add(account);
    }
    for (const value of [nonce, nonceAccount?.nonce ?? nonce]) {
      if (isZero(exactly(32, value, "A nonce"))) {
        throw new Error(`${address} has no nonce: an account is not finished`);
      }
    }
  }
  // No key signs a transaction for an address off the curve: the fee payer,
  // a signer of `before` or `after`, or one of `instructions` that is not an
  // acting vector's. A vector or system address signs only in the `Passthrough`.
  const accounts = new Set(signers.flatMap(({ address, systemAddress }) => [address, systemAddress].map(String)));
  const signing = (ixs: TransactionInstruction[]) =>
    ixs.flatMap((ix) => ix.keys.filter((key) => key.isSigner).map(({ pubkey }) => pubkey));
  const outer = [feePayer, ...signing([...before, ...after])];
  for (const pubkey of outer) {
    if (accounts.has(pubkey.toBase58())) {
      throw new Error(
        `${pubkey.toBase58()} is a vector account's: it signs only what the accounts run, in the Passthrough`
      );
    }
  }
  const inner = signing(instructions).filter((pubkey) => !accounts.has(pubkey.toBase58()));
  for (const pubkey of [...outer, ...inner]) {
    if (!PublicKey.isOnCurve(pubkey.toBytes())) {
      throw new Error(`${pubkey.toBase58()} is off the curve: no key signs a transaction for it`);
    }
  }
  const validUntil = fits(64, params.validUntil, "validUntil");

  // The advance: each vector account and its nonce account, if it signs over
  // one, and then the sysvar. Its data is the expiry, `u64::MAX` for none.
  const advance = new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      ...signers
        .flatMap(({ address, nonceAccount }) => [address, nonceAccount?.address ?? []].flat())
        .map((pubkey) => ({ pubkey, isSigner: false, isWritable: true })),
      readonly(SYSVAR_INSTRUCTIONS_PUBKEY),
    ],
    data: new Uint8Array(9),
  });
  advance.data[0] = VectorInstruction.Advance;
  view(advance.data).setBigUint64(1, validUntil, true);
  const rest = [advance, ...(instructions.length > 0 ? [passthrough(signers, instructions)] : []), ...after];

  // Each `Verify` before the digest and the signature are known: for a key
  // that changes as it signs, its updates (see `verifyHead`), then the
  // signature; for one that never changes, the signature alone. The digest's
  // address and the signature cannot be in what is hashed, so what stands in
  // for them is not; the data's length is.
  const updates = signers.map(({ address, key, updates }) => {
    try {
      return verifyHead(key.stateLength, updates);
    } catch (error) {
      throw new Error(`${address.toBase58()}: ${(error as Error).message}`);
    }
  });
  const verifies = signers.map(
    ({ key, address }, i) =>
      new TransactionInstruction({
        programId: key.verifier,
        keys: [readonly(address), readonly(PublicKey.default), ...key.verifyAccounts],
        data: concatBytes(updates[i], new Uint8Array(key.signatureLength)),
      })
  );

  // The runtime writes each account's flags as the whole transaction has them:
  // signer (1) or writable (2) if any instruction says so, and the fee payer
  // always both. The digest has neither: only the `Verify`s name it.
  const all = [...before, ...verifies, ...rest];
  const first = before.length;
  const index = first + signers.length;
  // The runtime makes each program the transaction runs read-only, whatever
  // an instruction asks, unless the upgradeable loader is in it: the digest
  // would cover a flag the sysvar never has. It makes the sysvars and
  // builtins read-only too.
  const programs = new Set(all.map((ix) => ix.programId.toBase58()));
  const metas = all.flatMap((ix) => ix.keys);
  const loaded = [...programs, ...metas.map(({ pubkey }) => pubkey.toBase58())].some(
    (address) => address === BPF_LOADER_UPGRADEABLE
  );
  for (const { pubkey, isWritable } of metas) {
    const address = pubkey.toBase58();
    if (isWritable && RESERVED.has(address)) {
      throw new Error(`${address} is a sysvar or a builtin program: it is never writable`);
    }
    if (isWritable && !loaded && programs.has(address)) {
      throw new Error(
        `${address} is a program the transaction runs, without the upgradeable loader: it is never writable`
      );
    }
  }
  const flags = new Map([[feePayer.toBase58(), 3]]);
  for (const { pubkey, isSigner, isWritable } of all.flatMap((ix) => ix.keys)) {
    const key = pubkey.toBase58();
    flags.set(key, (flags.get(key) ?? 0) | Number(isSigner) | (Number(isWritable) << 1));
  }
  // In the instructions sysvar an instruction is its accounts (their number,
  // then the flags and the address of each), its program, and its data behind
  // its length. Each part here is the bytes, and whether they are hashed.
  const parts = all.map((ix, i): [Uint8Array, boolean][] => {
    const verify = first <= i && i < index;
    const signature = verify ? updates[i - first].length : ix.data.length;
    return [
      [u16(ix.keys.length), true],
      ...ix.keys.flatMap(({ pubkey }, j): [Uint8Array, boolean][] =>
        verify && j === 1
          ? [
              [Uint8Array.of(0), true],
              [pubkey.toBytes(), false],
            ]
          : [
              [Uint8Array.of(flags.get(pubkey.toBase58())!), true],
              [pubkey.toBytes(), true],
            ]
      ),
      [ix.programId.toBytes(), true],
      [u16(ix.data.length), true],
      [ix.data.subarray(0, signature), true],
      [ix.data.subarray(signature), false],
    ];
  });
  // The sysvar starts with the number of instructions and where each starts,
  // and ends with the index of the running one: the `Advance`.
  let offset = 2 + 2 * all.length;
  const offsets = parts.map((instruction) => {
    const start = offset;
    // Each account is 33 bytes here and 1 in the transaction: a transaction
    // that fits can still start an instruction past what a u16 holds.
    if (start > 0xffff) throw new Error("an instruction starts past 64 KiB of the instructions sysvar");
    offset += instruction.reduce((len, [bytes]) => len + bytes.length, 0);
    return u16(start);
  });
  const transaction = sha256(
    u16(all.length),
    ...offsets,
    ...parts.flat().flatMap(([bytes, hashed]) => (hashed ? [bytes] : [])),
    u16(index)
  );

  const digest = signers.reduce((digest, { nonce, nonceAccount }) => {
    // Over a nonce account, a key signs its nonce and the vector's own, so
    // moving the vector's cancels what was signed over any of them.
    const over = nonceAccount ? sha256(nonceAccount.nonce, nonce) : nonce;
    return sha256(digest, over);
  }, transaction);

  // The digest is an address, with no account there: every `Verify` names
  // it, and the transaction holds it once.
  const name = new PublicKey(digest);
  // Copies again: what it returns is the caller's to change.
  const assemble = (signatures: Uint8Array[]): TransactionInstruction[] =>
    [
      ...before,
      ...verifies.map(
        (verify, i) =>
          new TransactionInstruction({
            ...verify,
            keys: [verify.keys[0], readonly(name), ...verify.keys.slice(2)],
            data: concatBytes(updates[i], signatures[i]),
          })
      ),
      ...rest,
    ].map(copy);
  // A V1 transaction's limits, which the runtime checks as it reads one.
  const over = (what: string, count: number, most: number) =>
    new Error(`the transaction has ${count} ${what}, over the ${most} of a V1 transaction`);
  const measured = assemble(verifies.map((verify, i) => verify.data.subarray(updates[i].length)));
  if (measured.length > MAX_V1_INSTRUCTIONS) {
    throw over("instructions", measured.length, MAX_V1_INSTRUCTIONS);
  }
  // Measured with every limit set, so whatever limits it is sent with fit.
  const v1 = createV1Transaction({
    feePayer,
    instructions: measured,
    recentBlockhash: PublicKey.default.toBase58(),
    limits: { heapSize: 256 * 1024, priorityFeeLamports: 1n },
  });
  const { header, staticAccountKeys } = v1.message;
  for (const [what, count, most] of [
    ["signatures", header.numRequiredSignatures, MAX_V1_SIGNATURES],
    ["addresses", staticAccountKeys.length, MAX_V1_ADDRESSES],
  ] as const) {
    if (count > most) throw over(what, count, most);
  }
  const size = v1.serialize().length;
  if (size > MAX_TRANSACTION_SIZE) {
    throw new Error(`the transaction is ${size} bytes, over the ${MAX_TRANSACTION_SIZE} of a V1 transaction`);
  }

  // The digest covers each signature's length: `Advance` refuses one of
  // another length.
  const encode = (i: number, signature: Uint8Array) => {
    const encoded = signers[i].key.encode(signers[i].update, signature);
    if (encoded.length !== signers[i].key.signatureLength) {
      throw new Error(
        `signature ${i} is ${encoded.length} bytes as its verifier reads it, not ${signers[i].key.signatureLength}`
      );
    }
    return encoded;
  };
  // Each key reads its own copy: one that changed it would change what the
  // next signs.
  return {
    digest: Uint8Array.from(digest),
    messages: signers.map(({ key }) => key.message(Uint8Array.from(digest))),
    rotates: signers.map(({ updates }) => updates.length > 0),
    encode,
    assemble,
  };
}

/**
 * A `Verify`'s data before its signature: nothing for a key that never
 * changes, and for another its updates: their number (u8), then each one's
 * offset (u16 LE), length (u16 LE) and bytes. Throws for updates the program
 * refuses: past `stateLength`, out of order or over each other, or any for a
 * key with no state.
 */
function verifyHead(stateLength: number, updates: StateUpdate[]): Uint8Array {
  if (stateLength === 0) {
    if (updates.length > 0) throw new Error("a key that never changes takes no update");
    return new Uint8Array();
  }
  if (updates.length > 255) throw new Error("over 255 updates");
  let end = 0;
  for (const { offset, bytes } of updates) {
    fits(16, offset, "An update's offset");
    fits(16, bytes.length, "An update's length");
    if (offset < end || offset + bytes.length > stateLength) {
      throw new Error(`updates past the key's stateLength of ${stateLength}, out of order or over each other`);
    }
    end = offset + bytes.length;
  }
  return concatBytes(
    Uint8Array.of(updates.length),
    ...updates.map(({ offset, bytes }) => concatBytes(u16(offset), u16(bytes.length), bytes))
  );
}

/**
 * The `Passthrough` that runs `instructions`, as each of the signers' vector
 * and system accounts that sign one of them.
 *
 * Accounts: `[instructions sysvar, vector..., {program, accounts...}...]`.
 * Data: `[VectorInstruction.Passthrough, signers (u8), system (u8)...,
 * instructions (u8), {accounts (u8), signers (u8), the index of each
 * account that signs (u8, increasing)..., data length (u16 LE), data}...]`.
 */
function passthrough(
  signers: Pick<Approval, "address" | "systemAddress">[],
  instructions: TransactionInstruction[]
): TransactionInstruction {
  const signing = new Set(
    instructions.flatMap((ix) => ix.keys.filter((key) => key.isSigner).map((key) => key.pubkey.toBase58()))
  );
  const acting = signers
    .flatMap(({ address, systemAddress }) => [
      { vector: address, system: 0, as: address.toBase58() },
      { vector: address, system: 1, as: systemAddress.toBase58() },
    ])
    .filter(({ as }) => signing.has(as));
  if (acting.length === 0) {
    throw new Error("No instruction has one of the accounts as a signer");
  }
  if (acting.length > MAX_PASSTHROUGH_SIGNERS) {
    throw new Error(`Over ${MAX_PASSTHROUGH_SIGNERS} accounts sign the instructions`);
  }
  if (instructions.length > 255) throw new Error("Over 255 instructions");
  for (const ix of instructions) {
    if (ix.keys.length > MAX_ACCOUNTS) throw new Error(`An instruction has over ${MAX_ACCOUNTS} accounts`);
    if (ix.data.length > 0xffff) throw new Error("An instruction has over 64 KiB");
  }

  const actors = new Set(acting.map(({ as }) => as));
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys: [
      readonly(SYSVAR_INSTRUCTIONS_PUBKEY),
      ...acting.map(({ vector }) => readonly(vector)),
      ...instructions.flatMap((ix) => [
        readonly(ix.programId),
        // The program gives the accounts their signature as it calls.
        ...ix.keys.map((key) => ({
          ...key,
          isSigner: key.isSigner && !actors.has(key.pubkey.toBase58()),
        })),
      ]),
    ],
    data: concatBytes(
      Uint8Array.of(
        VectorInstruction.Passthrough,
        acting.length,
        ...acting.map(({ system }) => system),
        instructions.length
      ),
      ...instructions.flatMap((ix) => [
        Uint8Array.of(ix.keys.length),
        signerIndices(ix.keys),
        u16(ix.data.length),
        ix.data,
      ])
    ),
  });
}

const readonly = (pubkey: PublicKey) => ({ pubkey, isSigner: false, isWritable: false });

/** A copy of `key`: a `PublicKey`'s bytes can change under it. */
const own = (key: PublicKey) => new PublicKey(key.toBytes());

/** `ix`, with its own accounts and data. */
const copy = (ix: TransactionInstruction) =>
  new TransactionInstruction({
    programId: own(ix.programId),
    keys: ix.keys.map((meta) => ({ ...meta, pubkey: own(meta.pubkey) })),
    data: Uint8Array.from(ix.data) as Buffer,
  });

/** How many of `keys` sign, then the index of each. */
function signerIndices(keys: TransactionInstruction["keys"]): Uint8Array {
  const signing = keys.flatMap((key, i) => (key.isSigner ? [i] : []));
  return Uint8Array.of(signing.length, ...signing);
}
