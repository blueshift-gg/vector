import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import {
  XMSS,
  createAdvanceInstruction,
  createRotatingAdvanceInstruction,
  rotatingAdvanceVectorDigest,
  createInitializeXmss,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  findVectorPda,
  vectorAccountLen,
  xmssIdentity,
  xmssNextKey,
} from "../src/index.js";

test("XMSS account and rotation digest match Rust", () => {
  // Shared with tests/xmss.rs; pins the 41-byte key and 1037-byte signature.
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const identity = xmssIdentity(publicKey);
  const receiver = new PublicKey(new Uint8Array(32).fill(9));
  const [pda, bump] = findVectorPda(XMSS, identity);
  expect(pda.toString()).toBe("gq47cD7Q9fX5YMoZ6dpMGKbJ2aG5t9RSCcdD2Dk5YgJ");
  expect(bump).toBe(255);
  // The header, the verifier and lengths, the key and its next leaf.
  expect(vectorAccountLen(XMSS)).toBe(76 + 36 + 45);

  const initialize = createInitializeXmss(receiver, publicKey);
  expect(initialize.keys[1].pubkey.toString()).toBe(pda.toString());
  expect(Array.from(initialize.data)).toEqual([2, XMSS.id, ...identity]);
  expect(Array.from(identity.subarray(36))).toEqual([...publicKey, 0, 0, 0, 0]);
  for (const length of [40, 42]) {
    expect(() => createInitializeXmss(receiver, new Uint8Array(length))).toThrow();
  }

  // Another key, at its first leaf.
  const nextKey = xmssNextKey(new Uint8Array(41).fill(7), 0);
  const passthrough = createPassthroughInstruction(XMSS, identity, [
    createWithdrawSubinstruction(XMSS, identity, receiver, 1234n),
  ]);
  // After the discriminator: validUntil (u64 LE, here never), the next key,
  // then the signature.
  const signature = new Uint8Array(XMSS.signatureLen);
  const advance = createRotatingAdvanceInstruction(XMSS, identity, nextKey, signature);
  expect(Array.from(advance.data.subarray(0, 54))).toEqual([0, ...new Array(8).fill(255), ...nextKey]);
  expect(advance.data.length).toBe(1 + 8 + 45 + XMSS.signatureLen);
  expect(createRotatingAdvanceInstruction(XMSS, identity, nextKey, signature, 77n).data.subarray(1, 9)).toEqual(
    Uint8Array.of(77, 0, 0, 0, 0, 0, 0, 0)
  );
  expect(() => createAdvanceInstruction(XMSS, identity, signature)).toThrow();
  for (const length of [41, 46]) {
    expect(() =>
      createRotatingAdvanceInstruction(XMSS, identity, new Uint8Array(length), signature)
    ).toThrow();
  }
  const digest = rotatingAdvanceVectorDigest(
    XMSS, new Uint8Array(32).fill(255), identity, nextKey, [], [passthrough]
  );
  expect(Buffer.from(digest).toString("hex")).toBe(
    "2e1dddfe3e8f0d0f70d7fd830afd2f6efd6bd4daf90e69cdc6798225ee8e0ee1"
  );
});
