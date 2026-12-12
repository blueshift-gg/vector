/** EIP-191 integration tests: the tests every scheme shares (`helpers.ts`). */
import { describeScheme, ethereumKey } from "./helpers.js";

describeScheme("eip191", ethereumKey(new Uint8Array(32).fill(0x01)));
