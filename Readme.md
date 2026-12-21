# Vector

**Solana accounts controlled by any kind of key.** An Ethereum wallet, a post-quantum key, or a scheme of your own signs a whole transaction offchain. Anyone can submit it, nobody can change it, and it lands once.

- **Any signing scheme.** A scheme is a small program, its *verifier*. Adding one is deploying one: Vector doesn't change, and no one has to approve it.
- **The signature covers the whole transaction.** Every instruction, account and amount. A relayer can pay the fee or refuse to send, and nothing else.
- **No replay, and no durable nonces.** Each signature is good for one state of the account. Give it an expiry, or cancel it by moving the nonce.
- **Nothing onchain beforehand.** The transaction stays private until it is submitted.

> [!WARNING]
> Vector 2.0 is not deployed and no audit of it is complete.

## How it works

An account acts only if its key approved *this exact transaction*, *once*. That is two questions, and two programs answer them:

| | Asks | Knows |
|---|---|---|
| **Verifier** | Did this key sign this digest? | One signing scheme. Nothing about transactions. |
| **Vector** | Is that digest this transaction, at this account's nonce? | Transactions and nonces. No cryptography. |

Both run in the transaction being approved, one right before the other:

```mermaid
sequenceDiagram
    participant S as Signer (offchain)
    participant R as Relayer
    participant V as Verifier
    participant P as Vector
    S->>S: digest = hash(transaction, nonce)
    S->>R: signature of the digest
    R->>V: Verify
    V->>V: the account's key signed this digest
    R->>P: Advance
    P->>P: the digest is this transaction, at this nonce
    P->>P: nonce = digest
    R->>P: Passthrough
    P->>P: run the instructions the key approved
```

A Solana transaction lands whole or not at all, so if `Advance` succeeded, the `Verify` before it did too. The digest becomes the account's next nonce, so the signature can't be used again.

A key that changes as it signs has a state: the start of its identity, `state_len` bytes, set when the account is created and checked by its verifier. Its `Verify` carries updates of the state, any number: each an offset in the state, a length and the bytes there, within `state_len`, in order and none over another. For XMSS, one update, the next leaf. Its verifier checks the state they make, the digest covers them, and `Advance` writes them over the account's. A key that never changes has a `state_len` of 0, and its `Verify` is the signature alone. The rest of the identity (a recovery key, say) never changes.

## Use it

Three calls: name a key, create its account, act as it. This sends SOL from an account that an Ethereum wallet controls:

```ts
import { createWithdrawInstruction, execute, fetchVectorAccount, validUntil, vector } from "@blueshift-gg/vector";
import { eip191 } from "@blueshift-gg/vector-eip191";

// A public key. No private key comes in.
const account = vector(eip191(ethAddress));

// Once. Anyone can pay for it.
await send(account.initialize(feePayer));

// Any instructions, with the account as their signer, signed by whatever
// holds the key: a wallet, a device, a server. It signs at the account's
// nonce, and lands within DEFAULT_VALID_SLOTS slots.
const { nonce } = await fetchVectorAccount(connection, account.address);
const { instructions, digest } = await execute({
  signers: [{ ...account.at(nonce), sign: (message) => wallet.personalSign(message) }],
  feePayer,
  instructions: [createWithdrawInstruction(account.address, receiver, 1_000_000n)],
  validUntil: await validUntil(connection),
});
await send(instructions);
```

The same in Rust, with an Ed25519 key (`fetch_vector_account` and `valid_until` are behind the `rpc` feature):

```rust
use vector_signer::{create_withdraw_instruction, execute, fetch_vector_account, valid_until, Account, Options, DEFAULT_VALID_SLOTS};

let account = Account::new(vector_ed25519::Ed25519::new(public_key));
let withdraw = create_withdraw_instruction(&account.address(), &receiver, 1_000_000);

let nonce = fetch_vector_account(&rpc, &account.address()).await?.nonce;
let valid_until = valid_until(&rpc, DEFAULT_VALID_SLOTS).await?;
let executed = execute(
    &mut [account.at(nonce, ()).sign_with(|message| Ok(key.sign(message).to_bytes().to_vec()))],
    &fee_payer,
    &[withdraw],
    &Options { before: &[], after: &[], valid_until },
)?;
```

The code doesn't change with the key:

- **Swap the key, keep the code.** A `Key` is a verifier's address and a public key. Every verifier's SDK makes one, and so can you, for a verifier of your own (`verifierKey` / `impl Key`). The private key only signs the bytes it is given.
- **A key that changes as it signs** names its update when it signs: `account.at(nonce, { leaf })` for XMSS.
- **Any program's instructions.** Build them with the account's address as the signer and pass them in. For a System transfer, use its system address (`account.systemAddress` / `account.system_address()`).
- **Several signers** are several entries in `signers`, of any schemes. They all sign the one transaction.
- **Every transaction expires.** `validUntil` is required. `validUntil(connection, slots)` / `valid_until(&rpc, slots)` reads the current slot and adds `slots`: `DEFAULT_VALID_SLOTS` (300, about two minutes) unless asked for more or fewer. A transaction that never expires (`2n ** 64n - 1n`, `u64::MAX`) and fails can be sent again by anyone who saw it. One that expires unsent still costs a key that changes as it signs the signature it made (XMSS: one leaf).
- **Cancel a signature** by moving the nonce: `cancel`, an `execute` with no instructions, sent alone.
- **It never sends, and never sees a private key.** You get instructions back, to send in any transaction in that order. Once it lands, `digest` is the account's nonce, so the next transaction can be signed at it before then.
- **Nothing is signed until everything checks out:** the keys, the nonces, a signer listed twice, the limits, the size of the transaction. A signature of the wrong length stops the signing. A one-time key signs last, and is never spent on a transaction that can't be built.
- **Keys on separate machines** use the two halves of `execute`. Everyone calls `prepare` with the same arguments, and each key signs its entry of `messages`; whoever has all the signatures calls `finish`.

Other languages can generate a client from [`idl.json`](idl.json).

### Change the key, keep the account

An account can migrate to another key, of any verifier: Ed25519 today, post-quantum tomorrow. Its address, its system address and everything they hold or control stay.

```ts
import { execute, vector } from "@blueshift-gg/vector";
import { mldsa44 } from "@blueshift-gg/vector-mldsa44";

const [first, ...after] = account.migrate(feePayer, mldsa44(publicKey));
const { instructions } = await execute({
  signers: [{ ...account.at(nonce), sign }],
  feePayer,
  validUntil,
  instructions: [first],
  after,
});
// From then on, the new key at the same address.
const migrated = vector(mldsa44(publicKey), account.address);
```

`Migrate`, signed by the current key, names the new one by `SHA256(verifier || key)`, so it costs the same for any key. Then `Initialize`, as for a new account, gives the account that key and no other. Send `after` with it when it fits, or in later transactions: ML-DSA-44 to ML-DSA-44 takes two. Until the last, nothing acts for the account, and anyone can send them.

- **The new key doesn't sign.** Make sure that you can sign with it first, and keep its bytes until the last `Initialize` lands. Once `Migrate` lands, the account holds only the hash: the old key can't withdraw, close or migrate it, and only the key whose hash it holds can finish it. An account whose key is lost, or whose verifier refuses that key, is lost with everything it holds.
- **Send the first `Initialize` with `Migrate` when it fits.** A key its verifier refuses then fails the whole transaction, and the account keeps its key. Named alone, it waits for a key that never lands.
- **Migrate before the old key is broken.** Whoever can sign with it can migrate the account too.
- **Don't close a migrated account that still owns anything.** Its address can be created again, with its first key.
- **Keep the address.** It is no longer the one the new key derives, so name it: `vector(key, address)` / `Account::from_address(address, key)`.

### Find your accounts again

A wallet lists the accounts it creates under its own address. Any device, explorer or app then finds them all from that address alone, after any number of migrations:

```ts
import { createTagInstruction, fetchTagged } from "@blueshift-gg/vector";

// Creating an account: one more instruction, signed by the wallet.
const instructions = [...account.initialize(wallet), createTagInstruction(wallet, account.address)];

// Anywhere, any time: the wallet's accounts, oldest first.
const accounts = await fetchTagged(connection, wallet);
```

The tag instruction is a transfer of nothing from the wallet to itself that names its tag, `SHA256("vector:tag" || wallet)` as an address no account is at, then the account: 150 compute units. Every RPC indexes the addresses a transaction names, so `fetchTagged` asks for the tag's signatures and reads the account from each. Rust has the same, `fetch_tagged` behind the `rpc` feature.

- **Once, at creation.** A migration keeps the address, so the account stays listed whatever key it holds, from whatever device.
- **Only the wallet lists.** Anyone can name a wallet's tag; only an instruction the wallet signed counts. To list an account later, one it takes over, the wallet sends the instruction alone.
- **Listing is public.** Anyone who knows the wallet finds its accounts, as anyone who sees the fee payer of their transactions already does. For accounts no one can link to a wallet, list them under an address used for nothing else.
- **A closed account stays listed:** `fetchVectorAccount` reads what each holds now.

## Verifiers

Each one lives in a repository of its own, with its program, its SDK and its tests. Vector itself is `vector6ET6FCE7SuVSX4sySruk7LmVKbgrHKfGZMeny`.

| In audit | Key | Signature | Compute units | Program ID |
|---|---|---|---|---|
| [**Ed25519**](https://github.com/blueshift-gg/vector-ed25519) | 32 B | 64 B | 5.1K | `ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG` |
| [**ML-DSA-44**](https://github.com/blueshift-gg/vector-mldsa44), post-quantum (FIPS 204) | 1,312 B | 2,420 B | 260K | `MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA` |

| Unaudited | Key | Signature | Compute units | Program ID |
|---|---|---|---|---|
| [**EIP-191**](https://github.com/blueshift-gg/vector-eip191), any Ethereum wallet | 20 B | 65 B | 26.8K | `eip191G8MwVXPBkUc9dcMZUtJRcx3iq52xcre29b7fi` |
| [**secp256k1**](https://github.com/blueshift-gg/vector-secp256k1), plain ECDSA | 33 B | 64 B | 71.3K | `k256PDSUyxCoQ2EVrta4HmzGU2gdz9VqxeTXqdSNgTi` |
| [**Falcon-512**](https://github.com/blueshift-gg/vector-falcon512), post-quantum | 897 B | 666 B | 165–175K | `Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb` |
| [**XMSS**](https://github.com/blueshift-gg/vector-xmss), post-quantum, 256 signatures per key | 41 B | 1,037 B | 38.3K | `xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt` |
| [**MAYO-2**](https://github.com/blueshift-gg/vector-mayo2), post-quantum, the smallest post-quantum signature here | 2,928 B | 239 B | 429K | `mayo2bhketWEHZRAEsRv6WuVfdqWMkkKxJNBbxLnvw1` |

The compute units are one signer's `Verify` and `Advance`, measured in Mollusk on the verifiable builds. They vary a little with the key and the transaction, and Falcon-512's with each signature.

**Write your own:** one function, on the [`vector-interface`](crates/verifier/) crate, and a test harness that runs it against Vector. Copy [vector-ed25519](https://github.com/blueshift-gg/vector-ed25519).

**Know whom you trust:** an account trusts its verifier and whoever can upgrade it. A verifier that accepts a bad signature gives its accounts away. It can't touch anyone else's: an account names its verifier, only its own key can change that, and Vector listens to no other.

## This repository

```text
programs/vector/    the Vector program
sdk/rust/           vector-signer: keys, accounts and transactions
sdk/ts/             @blueshift-gg/vector: the same; each verifier's repository ships its keys
crates/verifier/    vector-interface: what Vector and a verifier agree on
crates/testing/     the harness verifiers are tested with
tests/              the program's tests, against real verifiers
```

```sh
cargo build-sbf --arch v3 --manifest-path programs/vector/Cargo.toml
cargo test --workspace

bun install && bun run test
bun run validator      # in another terminal
bun run test:e2e
```

## License

[MIT](LICENSE)
