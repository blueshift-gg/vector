# Vector

**Solana accounts controlled by any kind of key.** An Ethereum wallet, a post-quantum key, or a scheme of your own signs a whole transaction offchain. Anyone can submit it, nobody can change it, and it lands once.

- **Any signing scheme.** A scheme is a small program, its *verifier*. Adding one is deploying one: Vector doesn't change, and no one has to approve it.
- **The signature covers the whole transaction.** Every instruction, account and amount. A relayer can pay the fee or refuse to send, and nothing else.
- **No replay, and no durable nonces.** Each signature is good for one state of the account. Give it an expiry, or cancel it by moving the nonce.
- **Nothing onchain beforehand.** The transaction stays private until it is submitted.

> [!WARNING]
> Vector 2.0 is not deployed and no audit of it is complete. The addresses of secp256k1, EIP-191 and Winternitz are placeholders.

## How it works

An account acts only if its key approved *this exact transaction*, *once*. That is two questions, and two programs answer them:

| | Asks | Knows |
|---|---|---|
| **Verifier** | Did this key sign this message? | One signing scheme. Nothing about transactions. |
| **Vector** | Is that message this transaction, at this account's nonce? | Transactions and nonces. No cryptography. |

Both run in the transaction being approved, one right before the other:

```mermaid
sequenceDiagram
    participant S as Signer (offchain)
    participant R as Relayer
    participant V as Verifier
    participant P as Vector
    S->>S: message = hash(transaction, nonce)
    S->>R: signature of the message
    R->>V: Verify
    V->>V: the account's key signed this message
    R->>P: Advance
    P->>P: the message is this transaction, at this nonce
    P->>P: nonce = message
    R->>P: Passthrough
    P->>P: run the instructions the key approved
```

A Solana transaction lands whole or not at all, so if `Advance` succeeded, the `Verify` before it did too. The message becomes the account's next nonce, so the signature can't be used again.

## Use it

The [Rust](sdk/rust/) and [TypeScript](sdk/ts/) SDKs are the same few functions. This sends SOL from an account controlled by an Ethereum key:

```ts
import {
  createPassthroughInstruction, createV1Transaction,
  createWithdrawSubinstruction, signAdvanceInstructions,
} from "@blueshift-gg/vector";
import { EIP191, signMessageEip191 } from "@blueshift-gg/vector/eip191";

// What the account does.
const withdraw = createWithdrawSubinstruction(EIP191, ethAddress, receiver, 1_000_000n);
const passthrough = createPassthroughInstruction(
  [{ verifier: EIP191, identity: ethAddress }],
  [withdraw]
);

// The `Verify` and the `Advance`, signed over the whole transaction.
const advance = signAdvanceInstructions(
  { verifier: EIP191, identity: ethAddress, nonce },
  (message) => signMessageEip191(ethKey, message),
  [],
  [passthrough],
  feePayer.publicKey
);

// Anyone can pay for it.
const transaction = createV1Transaction({
  feePayer: feePayer.publicKey,
  instructions: [...advance, passthrough],
  recentBlockhash,
});
```

In Rust, for an Ed25519 key and any signer you like:

```rust
let withdraw = create_withdraw_subinstruction(&ED25519, &public_key, &receiver, 1_000_000);
let passthrough = create_passthrough_instruction(
    &[PassthroughSigner::vector(&ED25519, &public_key)],
    &[withdraw],
);
let mut instructions = sign_advance_instructions(
    AdvanceSigner::new(&ED25519, &public_key),
    &nonce,
    |message| key.sign(&signed(message)).to_bytes(),
    &[],
    std::slice::from_ref(&passthrough),
    None,
    None,
);
instructions.push(passthrough);
```

An account is named by its verifier and its key, and `createInitializeInstruction` / `create_initialize_instruction` creates it. The same calls work for every verifier, yours included.

## Verifiers

Each one lives in a repository of its own, with its program, its SDK and its tests.

| In audit | Key | Signature | Compute units |
|---|---|---|---|
| [**Ed25519**](https://github.com/blueshift-gg/vector-ed25519) | 32 B | 64 B | 13.6K |
| [**ML-DSA-44**](https://github.com/blueshift-gg/vector-mldsa44), post-quantum (FIPS 204) | 1,312 B | 2,420 B | 262K |

| Unaudited | Key | Signature | Compute units |
|---|---|---|---|
| [**EIP-191**](https://github.com/blueshift-gg/vector-eip191), any Ethereum wallet | 20 B | 65 B | 26.6K |
| [**secp256k1**](https://github.com/blueshift-gg/vector-secp256k1), plain ECDSA | 33 B | 64 B | 72.6K |
| [**Falcon-512**](https://github.com/blueshift-gg/vector-falcon512), post-quantum | 897 B | 666 B | ~180K |
| [**Winternitz**](https://github.com/blueshift-gg/vector-winternitz), post-quantum, one signature per key | 41 B | 849 B | 38.6K, with a withdraw |
| [**XMSS**](https://github.com/blueshift-gg/vector-xmss), post-quantum, 256 signatures per key | 41 B | 1,037 B | 38.0K |
| [**MAYO-2**](https://github.com/blueshift-gg/vector-mayo2), post-quantum, the smallest post-quantum signature here | 2,928 B | 239 B | 431K |

The compute units are one signer's `Verify` and `Advance`, measured in Mollusk. They vary a little with the key and the transaction.

**Write your own:** one function, on the [`solana-vector-verifier`](crates/verifier/) crate, and a test harness that runs it against Vector. See [Writing a verifier](docs/verifiers.md).

**Know whom you trust:** an account trusts its verifier and whoever can upgrade it. A verifier that accepts a bad signature gives its accounts away. It can't touch anyone else's: an account's address commits to its verifier, and Vector listens to no other.

## Documentation

| | |
|---|---|
| [Protocol](docs/protocol.md) | The message, the accounts, every instruction and error. What is signed, and what is not. |
| [Signing safely](docs/signing.md) | Expiry, revocation, several signers, parallel transactions, pre-signed chains, relayers. |
| [Writing a verifier](docs/verifiers.md) | What a verifier must do, what it can't do, and how to test it. |

## This repository

```text
programs/vector/    the Vector program
sdk/rust/           solana-vector-sdk: its address, accounts and instruction builders
sdk/ts/             @blueshift-gg/vector: the same, with signers for every verifier but MAYO-2
crates/verifier/    solana-vector-verifier: what Vector and a verifier agree on
crates/testing/     the harness verifiers are tested with
tests/              the program's tests, against real verifiers
```

```sh
cargo build-sbf --arch v0 --manifest-path programs/vector/Cargo.toml
cargo test --workspace

bun install && bun run test
bun run validator      # in another terminal; Agave 4.2.2 or later
bun run test:e2e
```

`--arch v0` matters: some dependencies call syscalls in a way an SBPF v3 build doesn't link.

## License

[MIT](LICENSE)
