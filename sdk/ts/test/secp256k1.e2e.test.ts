/** secp256k1 (plain ECDSA) integration tests: the tests every scheme shares (`helpers.ts`). */
import { describeScheme, secp256k1Key } from "./helpers.js";

describeScheme("secp256k1", secp256k1Key(new Uint8Array(32).fill(0x01)));
