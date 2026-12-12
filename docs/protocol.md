# Protocol

How Vector works, exactly. Program ID: `vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV`.

- [The message](#the-message)
- [What is not signed](#what-is-not-signed)
- [Accounts](#accounts)
- [Instructions](#instructions)
- [Errors](#errors)
- [Transactions](#transactions)

## The message

Every signer of a transaction signs the same 32 bytes:

```text
message = SHA256(every instruction before the Verifys || the Advance and all after it)
message = SHA256(message || nonce || 0)                  for each signer, in order
          SHA256(message || nonce || 1 || next_key)      if its key rotates

signed  = "vector:" || message
```

Instructions are hashed as the instructions sysvar holds them: program, accounts, signer and writable flags, data. The index of the `Advance`, which ends the sysvar, is hashed too. `nonce` is the account's, or over a [nonce account](#nonce-account) `SHA256(its nonce || the vector's)`.

So the message commits to the exact transaction, its expiry, every signer's state and every next key. It is 32 bytes however large the transaction, which keeps verifying cheap.

**It is also the next nonce.** `Advance` stores it in every account that signed. Each nonce depends on the whole history of the account, and no future one is valid before its turn. The signature is not part of it: ECDSA signatures are malleable, and two over one message are the same approval.

**Why the prefix.** Without `vector:`, anything that gets a wallet to sign 32 bytes, such as a login challenge, could be given a message of an attacker's choosing. With it, a signature made for another purpose authorizes nothing.

## What is not signed

A signature can't cover itself, and the message can't cover an instruction that names it. So the `Verify`s are left out, except for their next keys. Each part is checked instead:

| Part of a `Verify` | Why nobody can change it |
|---|---|
| Its message | `Advance` computes the message and refuses any other, or one marked writable. |
| Its vector account | `Advance` refuses any but the one it advances. |
| Its program | `Advance` refuses any but the verifier the account names. |
| Its signature | The verifier checks it. |
| Further accounts | Vector ignores them. A verifier that reads one must validate it. |

## Accounts

### Vector account

A PDA of `["vector", SHA256(verifier || key)]`, for the key it was created with. The address never changes, even when the key does. The same key under two verifiers is two accounts.

| Offset | Field | |
|---|---|---|
| 0 | `nonce` | 32 bytes. Zero while the account is being created. |
| 32 | `seed` | `SHA256(verifier \|\| key)`, of the first key |
| 64 | `verifier` | the program that checks its signatures |
| 96 | `created` | the slot it was created in, `u64` |
| 104 | `bump` | |
| 105 | `system_bump` | |
| 106 | padding | 6 bytes |
| 112 | `identity` | the key, as its verifier reads it |

The program owns this account, so it can't pay for a System transfer or be allocated. For that, each has a **system PDA**: `[vector address, system_bump]`, owned by the System program. `Passthrough` signs as either.

### Nonce account

A keypair account of 72 bytes owned by the program, for a vector that needs [more than one transaction in flight](signing.md#run-transactions-in-parallel).

| Offset | Field | |
|---|---|---|
| 0 | `nonce` | 32 bytes |
| 32 | `vector` | the vector account whose key signs over it |
| 64 | `created` | the slot it was created in, `u64` |

No vector account is this short, so the length tells the two apart.

## Instructions

| | Name | Who can call it |
|---|---|---|
| 0 | [`Advance`](#advance) | top level only, after a `Verify` for each signer |
| 1 | [`Passthrough`](#passthrough) | top level only, after an `Advance` that lists its signers |
| 2 | [`Initialize`](#initialize) | anyone, for any key |
| 3 | [`Withdraw`](#withdraw-and-close) | the vector, through `Passthrough` |
| 4 | [`Close`](#withdraw-and-close) | the vector, through `Passthrough` |
| 5 | [`InitializeNonce`](#nonce-accounts) | anyone, with the new account's signature |
| 6 | [`CloseNonce`](#nonce-accounts) | the vector, through `Passthrough` |

### `Verify`

The verifier's instruction, one per signer, right before the `Advance`:

```text
accounts: [vector, message]                     both read-only
data:     0 || signature
          1 || next_key || signature            next_key is as long as the identity
```

The message is an *address*, with no account there. Every `Verify` names the same one, so a transaction holds those 32 bytes once, however many sign.

### `Advance`

```text
accounts: [vector_1, (nonce account), ..., vector_n, instructions sysvar]
data:     [0, valid_until (u64 LE)]             u64::MAX never expires
```

It fails unless:

1. the slot is not past `valid_until`;
2. the `n` instructions right before it are its signers' `Verify`s, in order;
3. each is of the verifier its account names, and on that account;
4. each names the message that this transaction and the accounts' nonces make.

Then the message becomes each signer's nonce, and each next key its account's key. A vector may be followed by one of its nonce accounts: then only the nonce account moves. An account is listed once. Only one `Advance` can land in a transaction, since each message would have to contain the other.

### `Passthrough`

```text
accounts: [instructions sysvar, vector_1, ..., vector_n, {program, accounts...}...]
data:     [1, n, system_1, ..., system_n, count, {num_accounts, data_len (u16 LE), data}...]
```

Runs instructions with the accounts as their signers: each as its vector account (`system = 0`) or its system PDA (`system = 1`). It checks no signature. It finds the transaction's first `Advance` before it, which must list every signer; that `Advance` succeeded, or the transaction would have failed.

At most 16 signers, the runtime's limit, and 64 accounts for each inner instruction.

### `Initialize`

```text
accounts: [payer, vector, system program, verifier]
data:     [2, key]
```

Creates the account of a key. Anyone can create anyone's: only the key can use it. The key is stored as given, and Vector never judges it.

It then asks the verifier what follows the key, and appends each answer ([`Expand`](verifiers.md#keys-that-need-preparing)). Most add nothing, and one call is enough. For a longer identity the instruction is sent again, with no key or the same one, until the account is complete. Until then it has no nonce, and nothing can act for it.

Calling it on a complete account succeeds and changes nothing, so a registration can safely be sent twice. Another key or verifier is refused.

The first nonce is `SHA256(seed || latest slot hash)`. An account that is closed and created again starts at a nonce it never had, so no old signature works.

### `Withdraw` and `Close`

`Withdraw` sends lamports, down to the account's rent. `Close` sends all of them and gives the account back to the System program, though not in the slot it was created.

Both take `[vector, receiver]` and need the vector's signature, which only `Passthrough` can give. The message covers the receiver and the amount.

### Nonce accounts

`InitializeNonce` takes `[nonce account, vector]`, for an account the System program just created. Its first nonce is `SHA256("nonce" || its address || latest slot hash)`. `CloseNonce` takes `[vector, nonce account, receiver]` and needs the vector's signature. Neither `Advance` nor `CloseNonce` takes a nonce account in the slot it was created, so one that is closed and created again never holds a nonce it had before.

## Errors

A bad signature, or an `Advance` whose `Verify` is not about this transaction, is `MissingRequiredSignature`. Other standard errors keep their meaning. Vector's own are `Custom(code)`, as `VectorError` in both SDKs:

| Code | Name | |
|---|---|---|
| 0 | `NotTopLevel` | `Advance` or `Passthrough` ran inside another instruction |
| 1 | `NotAdvanced` | no earlier `Advance`, or the first does not list a signer |
| 2 | `ForeignNonce` | the nonce account is another vector's |
| 3 | `FreshNonce` | the nonce account was created in this slot |
| 4 | `FreshVector` | `Close` in the slot the account was created |
| 5 | `Expired` | the slot is past `valid_until` |
| 6 | `ListedTwice` | `Advance` lists an account twice |

A verifier's `Verify` has codes of its own.

## Transactions

The SDK builds [V1 transactions](https://solana.com/upgrades/larger-transaction-sizes) (SIMD-0385): up to 4,096 bytes, which post-quantum signatures need. A legacy transaction works wherever it fits in 1,232.

A V1 transaction carries its compute and data limits and its priority fee outside its instructions, so they are not signed: whoever submits it sets them. It gets nothing for a limit it leaves out. `createV1Transaction` asks for the most allowed unless told otherwise. V1 transactions take no address lookup tables.
