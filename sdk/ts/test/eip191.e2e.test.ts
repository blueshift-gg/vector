/** EIP-191 integration tests: the tests every scheme shares (`helpers.ts`). */
import { EIP191, eip191EthAddress, signMessageEip191 } from "../src/schemes/eip191.js";
import { describeScheme } from "./helpers.js";

const KEY = new Uint8Array(32);
KEY[31] = 0x01;

describeScheme("eip191", EIP191, eip191EthAddress(KEY), (message) =>
  signMessageEip191(KEY, message)
);
