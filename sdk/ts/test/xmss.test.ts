import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import {
  VECTOR_HEADER_LEN,
  createInitializeInstruction,
  createPassthroughInstruction,
  createWithdrawInstruction,
  findVectorPda,
  createAdvanceInstructions,
  advanceMessage,
} from "../src/index.js";
import { XMSS, xmssIdentity, xmssNextKey } from "../src/schemes/xmss.js";

test("XMSS account and rotation message match Rust", () => {
  // Shared with tests/xmss.rs.
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const identity = xmssIdentity(publicKey);
  const receiver = new PublicKey(new Uint8Array(32).fill(9));
  const [pda, bump] = findVectorPda(XMSS, identity);
  expect(pda.toString()).toBe("wNwx7zjap1pSsTDpNBXpv1C5zbBm8nmCnfsw5gT3Gvq");
  expect(bump).toBe(253);
  expect(VECTOR_HEADER_LEN + identity.length).toBe(112 + 45);

  const initialize = createInitializeInstruction(receiver, XMSS, identity);
  expect(initialize.keys[1].pubkey.toString()).toBe(pda.toString());
  expect(Array.from(initialize.data)).toEqual([2, ...identity]);
  expect(Array.from(identity)).toEqual([...publicKey, 0, 0, 0, 0]);

  const nextKey = xmssNextKey(new Uint8Array(41).fill(7), 0);
  const passthrough = createPassthroughInstruction([{ verifier: XMSS, identity }], [
    createWithdrawInstruction(findVectorPda(XMSS, identity)[0], receiver, 1234n),
  ]);
  const nonce = new Uint8Array(32).fill(255);
  const message = advanceMessage([{ verifier: XMSS, identity, nextKey, nonce }], [], [passthrough]);
  expect(Buffer.from(message).toString("hex")).toBe(
    "7e8c0a5f9ae276bee3f044745a52240452a8f4aeeca2fdf8598780e3d84ee4f4"
  );

  // The Verify names the message and carries the next key and the
  // signature; the advance only the expiry (u64 LE, here never).
  const signature = new Uint8Array(1037).fill(5);
  const [verify, advance] = createAdvanceInstructions(message, [{ verifier: XMSS, identity, nextKey, signature }]);
  expect(verify.programId.equals(XMSS)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([pda, new PublicKey(message)]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([1, ...nextKey, ...signature]);
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255)]);
  expect(advance.keys[0]).toEqual({ pubkey: pda, isSigner: false, isWritable: true });
  expect(
    createAdvanceInstructions(message, [{ verifier: XMSS, identity, nextKey, signature }], 77n)[1].data.subarray(1)
  ).toEqual(Uint8Array.of(77, 0, 0, 0, 0, 0, 0, 0));

});
