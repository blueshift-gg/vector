/** Helpers and numbers shared by the SDK. Internal: not exported from the package. */
import { sha256 as nobleSha256 } from "@noble/hashes/sha256";
import { concatBytes } from "@noble/hashes/utils";

export { concatBytes };

export function sha256(...parts: Uint8Array[]): Uint8Array {
  return nobleSha256(parts.length === 1 ? parts[0] : concatBytes(...parts));
}

/** A view of `bytes` for reading and writing little-endian numbers. */
export function view(bytes: Uint8Array): DataView {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/** Length of the `validUntil` that starts `advance` data: a slot (u64 LE). */
export const VALID_UNTIL_LEN = 8;

/** A `validUntil` that never expires: `u64::MAX`. */
export const NEVER_EXPIRES = 0xffff_ffff_ffff_ffffn;

/** The most an account grows in one instruction. */
export const MAX_PERMITTED_DATA_INCREASE = 10240;
