import { expect, test } from "vitest";
import { PublicKey, SYSVAR_INSTRUCTIONS_PUBKEY } from "@solana/web3.js";
import { createCloseInstruction, execute, initialize } from "../src/index.js";
import { WINTERNITZ, winternitzIdentity, winternitzSigner } from "../src/schemes/winternitz.js";

// The address and the digest are as the Rust SDK makes them.
test("Winternitz account and rotation digest match Rust", async () => {
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const nextKey = new Uint8Array(41).fill(7);
  const signature = new Uint8Array(849).fill(5);
  const signer = winternitzSigner(publicKey, nextKey, () => signature);
  const [payer, receiver] = [8, 9].map((byte) => new PublicKey(new Uint8Array(32).fill(byte)));
  expect(signer.address.toBase58()).toBe("FW9iiCR12EJGH8kVdLiobJ4MZJKf35a7ZxbTYmKQtE4E");

  const [create, ...more] = initialize(payer, signer);
  expect(more).toEqual([]);
  expect(create.keys[1].pubkey).toEqual(signer.address);
  expect(Array.from(create.data)).toEqual([2, ...winternitzIdentity(publicKey)]);

  const run = (validUntil?: bigint) =>
    execute({
      signers: [{ signer, nonce: new Uint8Array(32).fill(255) }],
      feePayer: payer,
      instructions: [createCloseInstruction(signer.address, receiver)],
      validUntil,
    });
  const { instructions, nextNonce } = await run();
  expect(Buffer.from(nextNonce).toString("hex")).toBe(
    "2a014ddf9a861c9f389d7f0597f00272e5cfaddae7c028730d192b0a65d4cdcd"
  );

  // The Verify names the digest and the instructions sysvar, and carries the
  // key and the signature; the advance the expiry (u64 LE, here never), then
  // the next key's hash.
  const [verify, advance] = instructions;
  expect(verify.programId.equals(WINTERNITZ)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([
    signer.address,
    new PublicKey(nextNonce),
    SYSVAR_INSTRUCTIONS_PUBKEY,
  ]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([...publicKey, ...signature]);
  const next = [1, ...winternitzIdentity(nextKey)];
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255), ...next]);
  expect(advance.keys[0]).toEqual({ pubkey: signer.address, isSigner: false, isWritable: true });
  const expiring = await run(77n);
  expect(Array.from(expiring.instructions[1].data)).toEqual([0, 77, 0, 0, 0, 0, 0, 0, 0, ...next]);
});
