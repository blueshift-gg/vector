import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import { createCloseInstruction, execute, initialize } from "../src/index.js";
import { WINTERNITZ, winternitzSigner } from "../src/schemes/winternitz.js";

// The address and the message are as the Rust SDK makes them.
test("Winternitz account and rotation message match Rust", async () => {
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const nextKey = new Uint8Array(41).fill(7);
  const signature = new Uint8Array(849).fill(5);
  const signer = winternitzSigner(publicKey, nextKey, () => signature);
  const [payer, receiver] = [8, 9].map((byte) => new PublicKey(new Uint8Array(32).fill(byte)));
  expect(signer.address.toBase58()).toBe("HWuuRM4UpgamkTf1yXQwAxpb38X6uzuKteeMPg8tayrv");

  const [create, ...more] = initialize(payer, signer);
  expect(more).toEqual([]);
  expect(create.keys[1].pubkey).toEqual(signer.address);
  expect(Array.from(create.data)).toEqual([2, ...publicKey]);

  const run = (validUntil?: bigint) =>
    execute({
      signers: [{ signer, nonce: new Uint8Array(32).fill(255) }],
      feePayer: payer,
      instructions: [createCloseInstruction(signer.address, receiver)],
      validUntil,
    });
  const { instructions, nextNonce } = await run();
  expect(Buffer.from(nextNonce).toString("hex")).toBe(
    "b7a9896530a7a7cb3e793db1465816fdeb559165f8de82dc8bedfd97ff498d12"
  );

  // The Verify names the message and carries the next key and the
  // signature; the advance only the expiry (u64 LE, here never).
  const [verify, advance] = instructions;
  expect(verify.programId.equals(WINTERNITZ)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([signer.address, new PublicKey(nextNonce)]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([1, ...nextKey, ...signature]);
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255)]);
  expect(advance.keys[0]).toEqual({ pubkey: signer.address, isSigner: false, isWritable: true });
  const expiring = await run(77n);
  expect(Array.from(expiring.instructions[1].data)).toEqual([0, 77, 0, 0, 0, 0, 0, 0, 0]);
});
