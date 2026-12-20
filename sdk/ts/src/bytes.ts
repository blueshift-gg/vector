/** Helpers shared by the SDK. Internal: not exported from the package. */
import { sha256 as nobleSha256 } from "@noble/hashes/sha256";
import { concatBytes } from "@noble/hashes/utils";

export { concatBytes };

export const sha256 = (...parts: Uint8Array[]): Uint8Array => nobleSha256(concatBytes(...parts));

/** A view of `bytes` for reading and writing little-endian numbers. */
export const view = (bytes: Uint8Array) =>
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

/** A copy of `bytes`, which came from the caller, if there are `length` of them. */
export function exactly(length: number, bytes: Uint8Array, what: string): Uint8Array {
  if (bytes.length !== length) throw new Error(`${what} is ${length} bytes, got ${bytes.length}`);
  // A copy: what a key holds does not change with the caller's buffer.
  return Uint8Array.from(bytes);
}

/** `value`, which came from the caller, if it fits: a `DataView` would write another number. */
export function fits(bits: number, value: bigint | number, what: string): bigint {
  const integer = BigInt(value);
  if (integer !== BigInt.asUintN(bits, integer)) throw new Error(`${what} must fit a u${bits}`);
  return integer;
}

/** Whether a nonce is zero: that of an account that is not finished. */
export const isZero = (nonce: Uint8Array) => nonce.every((byte) => byte === 0);

/** `value` as a u16 LE, if it fits one. */
export const u16 = (value: number) => {
  fits(16, value, `${value}`);
  return Uint8Array.of(value & 0xff, value >> 8);
};
