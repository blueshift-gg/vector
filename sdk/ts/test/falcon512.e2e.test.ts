/**
 * Falcon-512 (post-quantum) integration tests: the tests every scheme shares
 * (`helpers.ts`). The account stores the prepared key, as the client
 * computed it.
 */
import {
  FALCON512,
  falcon512Identity,
  falcon512Keygen,
  signMessageFalcon512,
} from "../src/schemes/falcon512.js";
import { describeScheme } from "./helpers.js";

// A fixed keypair (48-byte noble keygen seed), so the account's address is
// the same in every run against a new validator.
const SEED = new Uint8Array(48);
SEED[47] = 0x01;
const KEYPAIR = falcon512Keygen(SEED);

describeScheme("falcon512", FALCON512, falcon512Identity(KEYPAIR.publicKey), (message) =>
  signMessageFalcon512(KEYPAIR, message)
);
