import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import { createWithdrawInstruction, execute, initialize } from "../src/index.js";
import { XMSS, xmssIdentity, xmssSigner } from "../src/schemes/xmss.js";

// The address and the digest are as the Rust SDK makes them.
test("XMSS account and rotation digest match Rust", async () => {
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const signature = new Uint8Array(1037).fill(5);
  // Leaf 0 is the lowest that may sign, and leaf 2 signs.
  const signer = xmssSigner(publicKey, 0, 2, () => signature);
  const [payer, receiver] = [8, 9].map((byte) => new PublicKey(new Uint8Array(32).fill(byte)));
  expect(signer.address.toBase58()).toBe("85oFi9EGe25EwEJdJBaAUceQPSrMorQewjRUAkSbEspL");

  const [create, ...more] = initialize(payer, signer);
  expect(more).toEqual([]);
  expect(create.keys[1].pubkey).toEqual(signer.address);
  expect(Array.from(create.data)).toEqual([2, ...xmssIdentity(publicKey, 0)]);

  const run = (validUntil?: bigint) =>
    execute({
      signers: [{ signer, nonce: new Uint8Array(32).fill(255) }],
      feePayer: payer,
      instructions: [createWithdrawInstruction(signer.address, receiver, 1234n)],
      validUntil,
    });
  const { instructions, nextNonce } = await run();
  expect(Buffer.from(nextNonce).toString("hex")).toBe(
    "9334bf36593e9f8419c1f1a918976282c22b1751b8f4a0e4647c5af338c80159"
  );

  // The Verify names the digest, and carries the key, the lowest leaf and the
  // signature; the advance the expiry (u64 LE,
  // here never), then the identity of leaf 3.
  const [verify, advance] = instructions;
  expect(verify.programId.equals(XMSS)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([
    signer.address,
    new PublicKey(nextNonce),
  ]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([...publicKey, 0, 0, 0, 0, ...signature]);
  const next = [1, ...xmssIdentity(publicKey, 3)];
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255), ...next]);
  expect(advance.keys[0]).toEqual({ pubkey: signer.address, isSigner: false, isWritable: true });
  const expiring = await run(77n);
  expect(Array.from(expiring.instructions[1].data)).toEqual([0, 77, 0, 0, 0, 0, 0, 0, 0, ...next]);
});
