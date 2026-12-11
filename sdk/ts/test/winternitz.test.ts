import { expect, test } from "vitest";
import { PublicKey } from "@solana/web3.js";
import {
  WINTERNITZ,
  VECTOR_HEADER_LEN,
  RejectedError,
  VectorError,
  createInitializeWinternitz,
  createPassthroughInstruction,
  createCloseSubinstruction,
  findVectorPda,
  createAdvanceInstructions,
  advanceVectorDigest,
} from "../src/index.js";
import { verifyAdvanceSignature } from "./helpers.js";

test("Winternitz account and rotation digest match Rust", () => {
  // Shared with tests/winternitz.rs.
  const publicKey = Uint8Array.from({ length: 41 }, (_, i) => i);
  const identity = publicKey;
  const receiver = new PublicKey(new Uint8Array(32).fill(9));
  const [pda, bump] = findVectorPda(WINTERNITZ, identity);
  expect(pda.toString()).toBe("HWuuRM4UpgamkTf1yXQwAxpb38X6uzuKteeMPg8tayrv");
  expect(bump).toBe(253);
  expect(VECTOR_HEADER_LEN + identity.length).toBe(112 + 41);

  const initialize = createInitializeWinternitz(receiver, publicKey);
  expect(initialize.keys[1].pubkey.toString()).toBe(pda.toString());
  expect(Array.from(initialize.data)).toEqual([2, ...WINTERNITZ.verifier.toBytes(), ...identity]);

  const nextKey = new Uint8Array(41).fill(7);
  const passthrough = createPassthroughInstruction([{ scheme: WINTERNITZ, identity }], [
    createCloseSubinstruction(WINTERNITZ, identity, receiver),
  ]);
  const nonce = new Uint8Array(32).fill(255);
  const { message, digest } = advanceVectorDigest({ scheme: WINTERNITZ, identity, nextKey }, nonce, [], [passthrough]);
  expect(Buffer.from(digest).toString("hex")).toBe(
    "75e9a8679ebde0309c3373ae60d8ec812e14a9c11faa65dfdf1550f92e01ba33"
  );

  // The Verify names the message and carries the next key and the
  // signature; the advance only the expiry (u64 LE, here never).
  const signature = new Uint8Array(849).fill(5);
  const [verify, advance] = createAdvanceInstructions(message, [{ scheme: WINTERNITZ, identity, nextKey, signature }]);
  expect(verify.programId.equals(WINTERNITZ.verifier)).toBe(true);
  expect(verify.keys.map((key) => key.pubkey)).toEqual([pda, new PublicKey(message)]);
  expect(verify.keys.some((key) => key.isSigner || key.isWritable)).toBe(false);
  expect(Array.from(verify.data)).toEqual([1, ...nextKey, ...signature]);
  expect(Array.from(advance.data)).toEqual([0, ...new Array(8).fill(255)]);
  expect(advance.keys[0]).toEqual({ pubkey: pda, isSigner: false, isWritable: true });
  expect(
    createAdvanceInstructions(message, [{ scheme: WINTERNITZ, identity, nextKey, signature }], 77n)[1].data.subarray(1)
  ).toEqual(Uint8Array.of(77, 0, 0, 0, 0, 0, 0, 0));

  // A key that changes signs over its own nonce only, as on chain.
  const overNonceAccount = () =>
    verifyAdvanceSignature(
      { scheme: WINTERNITZ, identity, nextKey, nonceAccount: receiver },
      { account: nonce, vector: nonce },
      [],
      [],
      signature
    );
  expect(overNonceAccount).toThrow(RejectedError);
  expect(overNonceAccount).toThrow(expect.objectContaining({ code: VectorError.KeyRotates }));
});
