/**
 * Falcon-512 (post-quantum) integration tests: the tests every scheme shares
 * (`helpers.ts`). The account stores the prepared key, as the client
 * computed it.
 */
import { describeScheme, falcon512Key } from "./helpers.js";

describeScheme("falcon512", falcon512Key(new Uint8Array(48).fill(0x01)));
