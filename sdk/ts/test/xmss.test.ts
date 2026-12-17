import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import { createWithdrawInstruction, execute, vector } from "../src/index.js";
import { XMSS, xmssIdentity, xmss } from "../src/schemes/xmss.js";

// The address and the digest are as the Rust SDK makes them.
test("XMSS account and rotation digest match Rust", async () => {
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  // At leaf 2, a u32 BE, as the approval names.
  const signature = Uint8Array.of(0, 0, 0, 2, ...new Uint8Array(1033).fill(5));
  const signer = vector(xmss(publicKey));
  const [payer, receiver] = [8, 9].map((byte) => new PublicKey(new Uint8Array(32).fill(byte)));
  expect(signer.address.toBase58()).toBe("263phMc81NF15KGV7By2Nb2uWJKucewNBABCHevhdUQy");

  const [create, ...more] = signer.initialize(payer);
  expect(more).toEqual([]);
  expect(create.keys[1].pubkey).toEqual(signer.address);
  // `mutable_len` 4: the update is the leaf.
  expect(Array.from(create.data)).toEqual([2, 4, 0, ...xmssIdentity(publicKey, 0)]);

  const run = (validUntil?: bigint) =>
    execute({
            // Leaf 2 signs.
      signers: [{ ...signer.at(new Uint8Array(32).fill(255), { leaf: 2 }), sign: () => signature }],
      feePayer: payer,
      instructions: [createWithdrawInstruction(signer.address, receiver, 1234n)],
      validUntil,
    });
  const { instructions, digest } = await run();
  expect(Buffer.from(digest).toString("hex")).toBe(
    "bb37364d6999f0c41ba155b8f6e27103286aabd843ae0921f7b6e56536a924e1"
  );

  // The Verify names the digest, and carries its update, leaf 3, behind its
  // length, then the signature; the advance the expiry (u64 LE, here never).
  const [verify, advance] = instructions;
  expect(verify.programId.equals(XMSS)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([
    signer.address,
    new PublicKey(digest),
  ]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([4, 0, 3, 0, 0, 0, ...signature]);
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255)]);
  expect(advance.keys[0]).toEqual({ pubkey: signer.address, isSigner: false, isWritable: true });
  const expiring = await run(77n);
  expect(Array.from(expiring.instructions[1].data)).toEqual([0, 77, 0, 0, 0, 0, 0, 0, 0]);
});
