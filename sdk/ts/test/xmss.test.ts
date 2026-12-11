import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import {
  XMSS,
  VECTOR_HEADER_LEN,
  RejectedError,
  VectorError,
  createInitializeXmss,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  xmssIdentity,
  xmssNextKey,
  findVectorPda,
  createAdvanceInstructions,
  advanceMessage,
} from "../src/index.js";
import { verifyAdvanceSignature } from "./helpers.js";

test("XMSS account and rotation message match Rust", () => {
  // Shared with tests/xmss.rs.
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const identity = xmssIdentity(publicKey);
  const receiver = new PublicKey(new Uint8Array(32).fill(9));
  const [pda, bump] = findVectorPda(XMSS, identity);
  expect(pda.toString()).toBe("GFkLBSuwd7s57X6rcsz4Y5Xh2Ew66CK7cQxKvX9yvyYX");
  expect(bump).toBe(254);
  expect(VECTOR_HEADER_LEN + identity.length).toBe(112 + 45);

  const initialize = createInitializeXmss(receiver, publicKey);
  expect(initialize.keys[1].pubkey.toString()).toBe(pda.toString());
  expect(Array.from(initialize.data)).toEqual([2, ...XMSS.verifier.toBytes(), ...identity]);
  expect(Array.from(identity)).toEqual([...publicKey, 0, 0, 0, 0]);

  const nextKey = xmssNextKey(new Uint8Array(41).fill(7), 0);
  const passthrough = createPassthroughInstruction([{ scheme: XMSS, identity }], [
    createWithdrawSubinstruction(XMSS, identity, receiver, 1234n),
  ]);
  const nonce = new Uint8Array(32).fill(255);
  const message = advanceMessage([{ scheme: XMSS, identity, nextKey, nonce }], [], [passthrough]);
  expect(Buffer.from(message).toString("hex")).toBe(
    "1b4ddc5ef8fd3423f87767f16823c9d52ebfbd93cb9cc79cb58df15b8c40cd39"
  );

  // The Verify names the message and carries the next key and the
  // signature; the advance only the expiry (u64 LE, here never).
  const signature = new Uint8Array(1037).fill(5);
  const [verify, advance] = createAdvanceInstructions(message, [{ scheme: XMSS, identity, nextKey, signature }]);
  expect(verify.programId.equals(XMSS.verifier)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([pda, new PublicKey(message)]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([1, ...nextKey, ...signature]);
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255)]);
  expect(advance.keys[0]).toEqual({ pubkey: pda, isSigner: false, isWritable: true });
  expect(
    createAdvanceInstructions(message, [{ scheme: XMSS, identity, nextKey, signature }], 77n)[1].data.subarray(1)
  ).toEqual(Uint8Array.of(77, 0, 0, 0, 0, 0, 0, 0));

  // A key that changes signs over its own nonce only, as on chain.
  const overNonceAccount = () =>
    verifyAdvanceSignature(
      { scheme: XMSS, identity, nextKey, nonceAccount: receiver },
      { account: nonce, vector: nonce },
      [],
      [],
      signature
    );
  expect(overNonceAccount).toThrow(RejectedError);
  expect(overNonceAccount).toThrow(expect.objectContaining({ code: VectorError.KeyRotates }));
});
