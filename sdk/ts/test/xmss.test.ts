import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import { createWithdrawInstruction, execute, initialize } from "../src/index.js";
import { XMSS, xmssNextKey, xmssSigner } from "../src/schemes/xmss.js";

// The address and the message are as the Rust SDK makes them.
test("XMSS account and rotation message match Rust", async () => {
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const nextKey = xmssNextKey(new Uint8Array(41).fill(7), 0);
  const signature = new Uint8Array(1037).fill(5);
  const signer = xmssSigner(publicKey, nextKey, () => signature);
  const [payer, receiver] = [8, 9].map((byte) => new PublicKey(new Uint8Array(32).fill(byte)));
  expect(signer.address.toBase58()).toBe("wNwx7zjap1pSsTDpNBXpv1C5zbBm8nmCnfsw5gT3Gvq");

  const [create, ...more] = initialize(payer, signer);
  expect(more).toEqual([]);
  expect(create.keys[1].pubkey).toEqual(signer.address);
  expect(Array.from(create.data)).toEqual([2, ...publicKey, 0, 0, 0, 0]);

  const run = (validUntil?: bigint) =>
    execute({
      signers: [{ signer, nonce: new Uint8Array(32).fill(255) }],
      feePayer: payer,
      instructions: [createWithdrawInstruction(signer.address, receiver, 1234n)],
      validUntil,
    });
  const { instructions, nextNonce } = await run();
  expect(Buffer.from(nextNonce).toString("hex")).toBe(
    "7e8c0a5f9ae276bee3f044745a52240452a8f4aeeca2fdf8598780e3d84ee4f4"
  );

  // The Verify names the message and carries the next key and the
  // signature; the advance only the expiry (u64 LE, here never).
  const [verify, advance] = instructions;
  expect(verify.programId.equals(XMSS)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([signer.address, new PublicKey(nextNonce)]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([1, ...nextKey, ...signature]);
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255)]);
  expect(advance.keys[0]).toEqual({ pubkey: signer.address, isSigner: false, isWritable: true });
  const expiring = await run(77n);
  expect(Array.from(expiring.instructions[1].data)).toEqual([0, 77, 0, 0, 0, 0, 0, 0, 0]);
});
