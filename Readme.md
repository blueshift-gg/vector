# Vector

[![mainnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector/badges/mainnet.json)](https://github.com/blueshift-gg/vector/actions/workflows/badges.yml)
[![devnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector/badges/devnet.json)](https://github.com/blueshift-gg/vector/actions/workflows/badges.yml)
[![audit](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector/badges/audit.json)](https://github.com/blueshift-gg/vector/actions/workflows/badges.yml)
[![formal verification](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector/badges/formal-verification.json)](https://github.com/blueshift-gg/vector/actions/workflows/badges.yml)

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

Three calls: name a key, create its account, act as it. This sends SOL from an account that an Ethereum wallet controls:

```ts
import { createWithdrawInstruction, execute, fetchVectorAccount, initialize, vectorAddress } from "@blueshift-gg/vector";
import { eip191Signer } from "@blueshift-gg/vector/eip191";

// A public key, and whatever signs for it: a wallet, a device, a server.
const signer = eip191Signer(ethAddress, (bytes) => wallet.personalSign(bytes));
const vector = vectorAddress(signer);

// Once. Anyone can pay for it.
await send(initialize(feePayer, signer));

// Any instructions, with the account as their signer.
const { nonce } = await fetchVectorAccount(connection, vector);
const { instructions, nextNonce } = await execute({
  signers: [{ signer, nonce }],
  feePayer,
  instructions: [createWithdrawInstruction(vector, receiver, 1_000_000n)],
  validUntil: slot + 150,
});
await send(instructions);
```

The same in Rust, with an Ed25519 key:

```rust
use solana_vector_sdk::{create_withdraw_instruction, execute, Options};

let mut signer = solana_vector_ed25519_sdk::signer(&public_key, |bytes| Ok(key.sign(bytes).to_bytes()));
let vector = signer.address();

let executed = execute(
    &mut [signer.at(nonce)],
    &fee_payer,
    &[create_withdraw_instruction(&vector, &receiver, 1_000_000)],
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

That is the whole API, and it doesn't change with the key:

- **Swap the signer, keep the code.** A `VectorSigner` is a verifier's address, a public key and a function that signs. Every verifier's SDK makes one, and so can you, for a verifier of your own.
- **Any program's instructions.** Build them with the account's address as the signer and pass them in. For a System transfer, use its system address (`systemAddress` / `system_address`).
- **Several signers** are several entries in `signers`, of any schemes. They all sign the one transaction.
- **It never sends, and never sees a private key.** You get instructions back, to send in any transaction in that order. `nextNonce` signs the transaction after it before this one lands.

Both SDKs also export each instruction's builder and the message, for what `execute` doesn't cover. Other languages can generate a client from [`idl.json`](idl.json).

## Verifiers

Each one lives in a repository of its own, with its program, its SDK and its tests.

| In audit | Key | Signature | Compute units |
|---|---|---|---|
| [**Ed25519**](https://github.com/blueshift-gg/vector-ed25519) | 32 B | 64 B | 13.6K |
| [**ML-DSA-44**](https://github.com/blueshift-gg/vector-mldsa44), post-quantum (FIPS 204) | 1,312 B | 2,420 B | 260K |

| Unaudited | Key | Signature | Compute units |
|---|---|---|---|
| [**EIP-191**](https://github.com/blueshift-gg/vector-eip191), any Ethereum wallet | 20 B | 65 B | 26.5K |
| [**secp256k1**](https://github.com/blueshift-gg/vector-secp256k1), plain ECDSA | 33 B | 64 B | 71.0K |
| [**Falcon-512**](https://github.com/blueshift-gg/vector-falcon512), post-quantum | 897 B | 666 B | ~174K |
| [**Winternitz**](https://github.com/blueshift-gg/vector-winternitz), post-quantum, one signature per key | 41 B | 849 B | 38.3K, with a withdraw |
| [**XMSS**](https://github.com/blueshift-gg/vector-xmss), post-quantum, 256 signatures per key | 41 B | 1,037 B | 37.8K |
| [**MAYO-2**](https://github.com/blueshift-gg/vector-mayo2), post-quantum, the smallest post-quantum signature here | 2,928 B | 239 B | 429K |

The compute units are one signer's `Verify` and `Advance`, measured in Mollusk on the verifiable builds. They vary a little with the key and the transaction.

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

To build the exact bytes that are deployed, in Docker, with [`solana-verify`](https://github.com/Ellipsis-Labs/solana-verifiable-build):

```sh
solana-verify build --library-name vector
solana-verify get-executable-hash target/deploy/vector.so
solana-verify get-program-hash -u mainnet-beta vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV
```

`--arch v0` matters: some dependencies call syscalls in a way an SBPF v3 build doesn't link.

### Deployments

Vector and each verifier are deployed the same way, by [one workflow](.github/workflows/deploy.yml): it ships the verifiable build, uploads the IDL, and records onchain the commit both came from. Mainnet takes only tagged releases.

The badges are [checked against the chain](.github/actions/badges/badges.py) every day. A network is *verified* only if the bytes running there are the ones OtterSec built from this repository. An audit counts for the commit it was made of, and turns *outdated* once the code differs.

## License

[MIT](LICENSE)
