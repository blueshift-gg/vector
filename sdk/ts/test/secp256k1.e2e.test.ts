/** secp256k1 (plain ECDSA) integration tests: the tests every scheme shares (`helpers.ts`). */
import {
  SECP256K1,
  secp256k1CompressedPubkey,
  signMessageSecp256k1,
} from "../src/schemes/secp256k1.js";
import { describeScheme } from "./helpers.js";

const KEY = new Uint8Array(32);
KEY[31] = 0x01;

describeScheme("secp256k1", SECP256K1, secp256k1CompressedPubkey(KEY), (message) =>
  signMessageSecp256k1(KEY, message)
);
