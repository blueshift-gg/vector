/**
 * `fixtures/vectors.json`, written by reference signers in Rust and checked
 * there by `vectors_are_what_the_program_and_sdk_compute`: two advances that
 * every scheme signs one of, the first signer over a nonce account, with a passthrough,
 * an expiry and the `Verify` of each signer, which the programs take there.
 * The SDK must rebuild every byte of it.
 */
import { expect, test } from "vitest";
import { PublicKey, TransactionInstruction } from "@solana/web3.js";
import { readFileSync } from "fs";
import { createWithdrawInstruction, prepare, vector, verifierKey } from "../src/index.js";
import { findSystemPda, findVectorPda } from "../src/address.js";
import { ED25519 } from "./schemes/ed25519.js";
import { EIP191 } from "./schemes/eip191.js";
import { FALCON512 } from "./schemes/falcon512.js";
import { MLDSA44 } from "./schemes/mldsa44.js";
import { SECP256K1 } from "./schemes/secp256k1.js";
import { WINTERNITZ } from "./schemes/winternitz.js";
import { XMSS } from "./schemes/xmss.js";

/** The schemes of each transaction: all seven do not fit one V1 transaction. */
const TRANSACTIONS = [
  [ED25519, EIP191, SECP256K1, MLDSA44],
  [FALCON512, WINTERNITZ, XMSS],
];

const fixtures = JSON.parse(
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

test.each(fixtures.map((fixture: any, i: number) => [i, fixture]) as [number, any][])(
  "transaction %i: every scheme's account, digest and instruction bytes match Rust",
  (i, fixture) => {
    const validUntil = BigInt(fixture.validUntil);
    const feePayer = new PublicKey(fixture.feePayer);
    const nonceAccount = new PublicKey(fixture.nonceAccount);
    const nonceAccountNonce = bytes(fixture.nonceAccountNonce);
    const listed = fixture.signers.map((signer: any) => ({
      // The key of its verifier as the fixture has it: the signatures are the
      // fixture's, as each verifier reads them.
      account: vector(
        verifierKey<Uint8Array>({
          verifier: new PublicKey(signer.verifier),
          identity: bytes(signer.identity),
          stateLength: signer.stateLength,
          update: (update) => update,
          signatureLength: bytes(signer.signature).length,
        })
      ),
      nonce: bytes(signer.nonce),
      json: signer,
    }));
    expect(listed.map((s: any) => s.json.verifier)).toEqual(TRANSACTIONS[i].map((s) => s.toBase58()));
    const { digest, finish } = prepare({
      // Each signs over its own nonce, or the first its nonce account's with its own.
      signers: listed.map(({ account, nonce, json }: any, i: number) => ({
        ...account.at(nonce, bytes(json.update)),
        nonceAccount: i === 0 ? { address: nonceAccount, nonce: nonceAccountNonce } : undefined,
      })),
      feePayer,
      instructions: [createWithdrawInstruction(listed[0].account.address, feePayer, 1_000n)],
      validUntil,
    });
    expect(hex(digest)).toBe(fixture.digest);
    const transaction = finish(listed.map((s: any) => bytes(s.json.signature)));
    const [advance, passthrough] = transaction.slice(-2);
    expect(transaction.slice(0, -2).map(json)).toEqual(fixture.verifies);
    expect(json(advance)).toEqual(fixture.advance);
    expect(json(passthrough)).toEqual(fixture.passthrough);

    for (const { account, nonce, json } of listed) {
      const [address, bump] = findVectorPda(account.key.verifier, account.key.identity);
      expect(address.toBase58()).toBe(json.vector);
      expect(bump).toBe(json.bump);
      expect(findSystemPda(address)[0].toBase58()).toBe(json.systemPda);
      const alone = prepare({
        signers: [account.at(nonce, bytes(json.update))],
        feePayer,
        instructions: [],
        after: [passthrough],
      });
      expect(hex(alone.digest)).toBe(json.aloneDigest);
    }
  }
);
