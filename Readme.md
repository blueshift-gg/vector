# Vector
Vector is a Solana primitive for offchain transaction signing: it lets an account be controlled by a key of any signing scheme, including ones Solana does not verify natively, and protects what that key signs against replay, with an optional expiry and without durable nonces.

It guarantees one thing: an account acts only if its key approved this exact transaction, once. That is two questions, and two programs answer them:

1. **Did this key sign this message, at the account's nonce?** The account's *verifier program* answers. It knows one signing scheme, and takes the message as 32 bytes: it knows nothing about transactions.
2. **Is that message this transaction?** Vector answers. It knows transactions, moves the nonce, and holds no cryptography.

Both run as top-level instructions of one transaction, and neither calls the other. The verifier's `Verify` goes right before Vector's `Advance`. A transaction lands whole or not at all, so if `Advance` succeeded, the `Verify` before it did too.

```mermaid
sequenceDiagram
    participant S as Signer, offchain
    participant R as Relayer
    participant V as Verifier program
    participant P as Vector program
    S->>S: message = SHA256(the transaction without the Verifys)
    S->>S: digest = SHA256(message, nonce, address, next key)
    S->>R: signature over vector: digest
    R->>V: Verify (vector account, message, next key, signature)
    V->>V: digest = SHA256(message, the account's nonce, its address, next key)
    V->>V: the signature is the stored key's over the digest
    R->>P: Advance (vector account, valid_until)
    P->>P: the instruction before is this account's verifier, on this account
    P->>P: and on the message this transaction makes
    P->>P: nonce = digest, key = next key
```

A scheme is a verifier program: Ed25519, plain secp256k1 ECDSA, Ethereum (EIP-191), and the post-quantum ML-DSA-44, Falcon-512, Winternitz and XMSS each have one (see [Verifiers](#verifiers)). One Vector program holds every account, and all of them share the account header and authorization flow. Winternitz and XMSS additionally rotate their key and require persistent signing state.

## Execution Model
A Vector authorization flow proceeds as follows:

1. A transaction is constructed offchain.
2. Every instruction in it except the signers' `Verify`s is SHA-256 hashed into a message, as the instructions sysvar will hold them. The message covers the `Advance`, and so its expiry slot.
3. Each signer hashes the message with its account's current nonce, address and next key into a digest, and signs `"vector:" || digest` offchain.
4. The transaction is submitted onchain, with one `Verify` per signer right before the `Advance`. Each names the message as an account: an address, with no account there.
5. Each `Verify` makes its signer's digest from that message and the account's nonce and address, and fails unless its signature is the account's key's over `"vector:" || digest`.
6. `Advance` checks the transaction has not expired, recomputes the message from the instructions sysvar, and fails unless each signer's `Verify` is on that message and on the signer's account.

If both succeed, Vector installs that same digest as its next nonce, creating a history-based hashchain. Any CPIs the signer authorized run in a sibling top-level `Passthrough` instruction in the same transaction (see [Passthrough CPI](#passthrough-cpi)); the digest commits to its exact bytes.

Pre-hashing with SHA-256 keeps the input handed to the verifier constant-sized regardless of how large the hosting transaction is, which dramatically reduces the work performed inside signature verification.

The fee payer or relayer is therefore not entrusted with authority over transaction contents at any time, as they are unable to alter the authorized transaction buffer without invalidating its corresponding signature.

### What a `Verify` carries
One signer's part of an advance:

```
accounts: [vector, message, nonce_account?]    // read-only
data:     0 || signature
          1 || next_key || signature           // next_key is as long as the stored key
```

The message is the hash of the transaction, as the address of an account: no account is there. Every signer's `Verify` names the same address, so a transaction holds those 32 bytes once, however many sign. The nonce account is there when the signature is over one (see [Nonce accounts](#nonce-accounts)).

The verifier makes the digest, `SHA256(message || nonce || address || next_key)`, from the message, the nonce the vector account holds (with a nonce account, `SHA256(its nonce || the vector's)`) and the vector's address. It reads the key from the account and fails unless the signature is that key's over `"vector:" || digest` (and, for a key that rotates, unless the next key is allowed). It writes nothing and needs no signer.

### What `Advance` checks
A `Verify` alone proves nothing: it says a key signed for some 32 bytes. `Advance` gives it meaning. It hashes the transaction into the message once, and for each account it lists, it checks that:

- the transaction has not expired (`valid_until`);
- the instructions right before it are its signers' `Verify`s, one each, in order;
- each is an instruction of the verifier program the account names;
- each is on the account, on the message this transaction makes, on the nonce account listed with the account if there is one, and on no other account.

Then it makes the digest that `Verify` checked, stores it as the account's nonce, and stores the next key, which it reads from the `Verify`'s data, as its key.

### What is signed, and what is not
The message is every instruction of the transaction except those `Verify`s, exactly as the instructions sysvar holds them, and then the index of the `Advance`. See [Digest Construction](#digest-construction).

The contents of the `Verify`s are deliberately unsigned: a signature cannot cover itself. That is safe because nothing in a `Verify` can change without one of the two programs refusing:

- **The message.** `Advance` computes it from the transaction, and refuses a `Verify` on another address.
- **The vector account and the nonce account.** The verifier makes the digest from them, and `Advance` refuses a `Verify` on any but the ones it advances.
- **The program.** `Advance` checks it against the verifier the account names.
- **The next key.** The digest takes it in, so the verifier refuses the signature with another.
- **The signature.** The verifier checks it. Another valid signature over the same digest is the same approval.
- **Any further account.** `Advance` refuses a `Verify` with one.

One thing can change, and changes nothing: whether the message's address is marked writable. It is an account of the `Verify`s alone, no account is there, and nobody can write to it.

A verifier validates everything it reads, because no signature vouches for it.

### Trust
An account trusts its verifier program, and whoever can upgrade it: a verifier that accepts a bad signature gives the account away, and Vector cannot tell. The verifier is part of the account's address, so it never changes. Vector keeps no list of verifiers and trusts none: a bad verifier harms only the accounts that name it.

## Transactions

Vector transactions are [V1 transactions](https://solana.com/upgrades/larger-transaction-sizes) (SIMD-0385, live on mainnet since epoch 1035), and both the SDK and the tests build them by default. A V1 transaction may be 4,096 bytes, which ML-DSA-44's key and signature, an XMSS `Verify` (1,082 bytes of signature and next key) and an `Advance` with several signers need; a legacy transaction stops at 1,232. The program reads only the instructions sysvar, so it accepts any format: a legacy transaction works where it fits, with its limits set by Compute Budget instructions that the message then covers.

A V1 transaction carries its limits in the message: compute units, loaded account data, heap and priority fee. They are not instructions, so they are not in the instructions sysvar and no Vector signer signs them: whoever submits the transaction can set them without new signatures. A V1 transaction gets nothing for a limit it leaves out, not even enough loaded data to load the program. `createV1Transaction` sets the most a transaction may request (1,400,000 compute units, 64 MiB of account data) unless told otherwise; tighter limits help a leader schedule it. V1 transactions take no address lookup tables. Local tests need Agave 4.2.2 or later (`solana-test-validator` included).

## Verifiers

Vector is one program, `vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV`, for every signing scheme. It checks no signature. It lives in [`programs/vector`](programs/vector/), with one file per instruction in [`src/instructions`](programs/vector/src/instructions/). A scheme is a verifier program in [`programs`](programs/), and an account names its verifier in its header and in its address. Adding a scheme is deploying a verifier: the Vector program does not change, and `Initialize` takes any verifier address but zero.

A verifier's instruction is `Verify`, with no discriminator (see [What a `Verify` carries](#what-a-verify-carries)). It reads the nonce at the start of its first account and the key at offset 112, after the header. Only [ML-DSA-44](#ml-dsa-44) has two more, to prepare its key.

[`crates/verifier`](crates/verifier/) is the contract the two programs share (those offsets, the `Verify`'s accounts and data, the digest, the `vector:` prefix) and the `Verify` handler every verifier runs: a new verifier program is its ID and one `verify(identity, entry)` function. [`crates/adapter`](crates/adapter/) (`vector-adapter`) is the client side: one module per verifier, with its `Scheme`, its identity and its `initialize` builder. `vector-core` knows no verifier.

| Verifier | Identity (the stored key) | Signature | Next key | What the key signs |
|----------|---------------------------|-----------|----------|--------------------|
| [Ed25519](programs/ed25519/) | 32-byte public key | 64 bytes `(R, s)` | none | `"vector:" \|\| digest` |
| [Secp256k1](programs/secp256k1/) | 33-byte compressed pubkey | 64 bytes `(r, s)` | none | its SHA-256 |
| [EIP-191](programs/eip191/) | 20-byte ETH address | 65 bytes `(r, s, v)` | none | its EIP-191 envelope |
| [Falcon-512](programs/falcon512/) | 1,024-byte prepared pubkey | 666 bytes, zero-padded compressed | none | `"vector:" \|\| digest` |
| [ML-DSA-44](programs/mldsa44/) | 20,544-byte prepared public key | 2,420 bytes | none | `"vector:" \|\| digest` |
| [Winternitz](programs/winternitz/) | 41-byte current key | 849 bytes | the next 41-byte key | its SHA-256 |
| [XMSS](programs/xmss/) | 41-byte current key + 4 B next leaf | 1,037 bytes | the next key and leaf, 45 bytes | its SHA-256 |

The verifiers' program IDs in this repository are placeholders until they are deployed. The compute units are those of one signer's `Verify` and `Advance`, measured with Mollusk on local SBPF. They are approximate: the message hash grows with the transaction.

| Verifier | Program ID (placeholder) | `Verify` + `Advance` |
|----------|--------------------------|----------------------|
| Ed25519 | `7x4nUXXKCHCfg6zCM2eHXcBYFVs7kJWkWqVX5EAR3sNf` | 13.7K CU |
| Secp256k1 | `7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV` | 72.9K CU |
| EIP-191 | `2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3` | 26.7K CU |
| Falcon-512 | `EziKVYLrMyDsHi8TLtKD6LQEkwAEa8eyCrywGJAL2CfJ` | 180K CU |
| ML-DSA-44 | `8pDjwAqThtE93dqcF4oa9ijsnQyiZV7qBcTuqJ6Hh59x` | 262K CU |
| Winternitz | `9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv` | 38.9K CU, with a `Withdraw` |
| XMSS | `DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P` | 38.2K CU |

### Ed25519
A verifier program, [`programs/ed25519`](programs/ed25519/). The key is the signer's 32-byte Ed25519 public key, stored as given. The 64-byte `(R, s)` signature is verified directly over the 39 bytes `"vector:" || digest`, with [`brine-ed25519`](https://github.com/zfedoran/brine-ed25519) and its `fast-sha512` feature. A key that is not a point of large order in its one canonical encoding never verifies: `brine-ed25519` refuses the eight points of small order, and the runtime refuses what does not decompress.

### Secp256k1 (plain ECDSA)
A standard secp256k1 ECDSA signer with sec1-compressed public keys. A verifier program, [`programs/secp256k1`](programs/secp256k1/). The key is the 33-byte compressed pubkey (`0x02`/`0x03` prefix + 32-byte x-coordinate). Signatures are 64 bytes `(r, s)` with no recovery byte; verification runs standard ECDSA via the [`solana-secp256k1-ecdsa`](https://crates.io/crates/solana-secp256k1-ecdsa) crate. `Initialize` stores the key as given; one that is not a compressed point of the curve never verifies.

This scheme is the natural fit for non-EIP-191 secp256k1 contexts (Bitcoin-style apps, generic crypto libraries) and pairs with anything producing standard ECDSA signatures.

### EIP-191 (Ethereum)
A verifier program, [`programs/eip191`](programs/eip191/). The key is the signer's 20-byte Ethereum address.

Signatures are 65 bytes: `r(32) || s(32) || v(1)`, where `v` is the ECDSA recovery ID, 0 to 3, or 27 more as wallets return it (27 or 28 in practice). Carrying `v` allows on-chain verification with a single `sol_secp256k1_recover` call.

Before signing and recovery, the 39 bytes `"vector:" || digest` are wrapped in an EIP-191 personal-sign envelope:

```
signed_hash = keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || digest)
```

This means any standard Ethereum wallet that supports `personal_sign` can produce valid Vector signatures. On-chain, the verifier applies the same EIP-191 wrapping before calling `secp256k1_recover`, then derives the Ethereum address via `keccak256(recovered_pubkey)[12..32]` and compares it against the stored address.

### Falcon-512
Vector supports the post-quantum [Falcon-512](https://falcon-sign.info/) lattice signature scheme through the verifier program in [`programs/falcon512`](programs/falcon512/), built on [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512). Falcon is not a NIST standard yet (FN-DSA is a draft).

**Reference.** The specification is [Falcon / FN-DSA](https://falcon-sign.info) (round 3, Falcon-512). `solana-falcon512` is a verify-only port; the reference implementation it is checked against is [PQClean](https://github.com/PQClean/PQClean)'s `falcon-512` (through `pqcrypto-falcon`, which signs in this repository's tests). Keys and signatures are made by a reference signer, never by Vector. The crate does not check that a public key came from real key generation, only that it parses, so a key nobody holds the secret to can be registered; that only strands the account of whoever registers it.

The key is the 897-byte wire pubkey. To keep verification cheap the account stores its *prepared* form (1024 bytes, with the forward NTT done), which the client computes and `Initialize` stores as given: `falcon512_identity` / `falcon512Identity` build it from the wire key. Nothing vouches for it at `Initialize`; `Verify` refuses a stored key with a coefficient out of range, every time, so a wrong one only strands the account of whoever registered it. An advance takes about 180K CU (it varies a little with the key and signature): set the transaction's compute limit to cover it and any other signers.

Falcon signatures are variable-length (compressed Huffman); the wire format zero-pads to 666 bytes so the signature length is constant.

### ML-DSA-44

A verifier program, [`programs/mldsa44`](programs/mldsa44/), for [ML-DSA-44 (FIPS 204)](https://csrc.nist.gov/pubs/fips/204/final) through [`solana-ml-dsa`](https://github.com/blueshift-gg/solana-ml-dsa), using SHAKE128/256 and an empty context. Rust callers supply signatures from an external signer; the TypeScript SDK uses Noble's `ml_dsa44`.

Verifying against the 1,312-byte public key expands it first, at about a million compute units. So the account stores the key already expanded, its *prepared* form: 20,544 bytes, which `Verify` reads in place. That is more than a transaction carries, so the verifier expands the key on chain, as the account is created, in one transaction:

```
System.CreateAccount(scratch)       20,544 bytes, owned by the verifier
verifier.Prepare(scratch)           data: the 1,312-byte public key
Vector.Initialize(source: scratch)  three times: an account grows 10,240 bytes an instruction
verifier.Close(scratch)             its lamports back to the payer
```

- **`Prepare`.** Told apart from `Verify` by the length of its data, which is the public key. Its one account is the scratch account, `[signer, mut]`, of the verifier.
- **`Initialize`** copies the scratch account's data into the vector account (see [Initialization](#initialization)).
- **`Close`.** Empty data, accounts `[scratch (signer, mut), receiver (mut)]`.

The scratch account signs the transaction, so no one else writes or closes it, and it is gone when the transaction ends. `create_initialize_mldsa44` / `createInitializeMlDsa44` build the six instructions. `mldsa44_identity` / `mldsa44Identity` compute the prepared key off chain, for the address.

Vector does not check that an identity is the expansion of a public key, and does not need to: an account's address commits to its identity, so an account is of a key only if its address is the one that key's expansion gives. Any other identity is a key of its creator's own making.

Registration takes about 1.1M CU, so a compute limit of 1,400,000, the default, and an advance about 262K CU. Both need a [V1 transaction](#transactions), as every Vector transaction is by default.

### Winternitz and XMSS

Two verifier programs, [`programs/winternitz`](programs/winternitz/) and [`programs/xmss`](programs/xmss/). Winternitz uses [`solana-winternitz`](https://github.com/blueshift-gg/solana-winternitz) (DKKW25 target-sum Winternitz with Keccak-256), and XMSS uses [`solana-xmss`](https://github.com/blueshift-gg/solana-xmss), a generalized XMSS tree of those one-time keys. The one-time instance has an 849-byte signature; the height-8 XMSS instance has a 1,037-byte signature and 256 leaves. Both public keys are 41 bytes. This XMSS variant is not compatible with RFC 8391.

**Transaction size.** An XMSS `Verify` is over the 1,232-byte legacy limit on its own (its signature and next key are 1,082 bytes): it only fits a [V1 transaction](#transactions), the default.

What the account stores after its header changes with every advance: a Winternitz account stores the 41-byte key that signs next, and an XMSS account its key and the lowest leaf that may sign next (`key[41] || next_leaf (u32 LE)`).

The address does not change: `seed = sha256(verifier || first identity)` is in the header and in the address. So the key can change without moving the account or its assets and authorities. This separation also appears in [Winterwallet's account layout](https://github.com/blueshift-gg/winterwallet/blob/672fc6789b1532ee680f24842d235e0be8737b61/program/src/state.rs).

Both SDKs expose `WINTERNITZ` / `XMSS` and initialization helpers. A Winternitz account's identity is its first public key, and an XMSS account's is `xmss_identity` / `xmssIdentity` of its first public key (that key at leaf 0): keep using it for every instruction and digest after rotation. Signing belongs to a persistent signer that records each leaf as used before it signs, such as the `SigningKey` of `@blueshift-gg/solana-winternitz/signer` or `@blueshift-gg/solana-xmss/signer` (Bun). The TypeScript SDK takes one: `signAdvanceInstructionsWinternitz(signer, identity, nonce, nextKey, pre, post, feePayer?)` and `signAdvanceInstructionsXmss(...)`, or `signDigestWinternitz` / `signDigestXmss` for an advance with several signers. Sync an XMSS signer with the account's counter first (`signer.requireNextLeafAtLeast(nextLeaf)`). An XMSS advance that keeps its key names the leaf after the one that signs it: `xmss_next_key(key, signer.next_leaf() + 1)` / `xmssNextKey`.

### Key rotation

A `Verify` for a Winternitz or XMSS account carries what the account holds next, and the digest covers it: the next Winternitz key, or the XMSS key and the lowest leaf that may sign next. Generate and persist a fresh signer, then authorize its public key with the current signer:

```text
Verify(next_public_key, current-key signature)   // on the vector account and the message
Advance
Passthrough([...actions])   // optional
```

`create_rotating_advance_instructions` / `createRotatingAdvanceInstructions` builds the first two, with `rotating_advance_vector_digest` / `rotatingAdvanceVectorDigest` for the digest. `Advance` stores the next key in place of the current one; the address, seed and bump remain fixed. Rotation stays within the account's verifier.

The verifier makes a signature that lands use its key up:

- **Winternitz.** Every `Verify` carries a next key, and refuses the key that just signed as the next one (`KeyReused`). A Winternitz account that only co-signs needs nothing but its `Verify` and its place in the `Advance`.
- **XMSS.** The account stores the lowest leaf that may sign next. `Verify` refuses a lower leaf (`LeafUsed`); a signer may skip leaves. The next key is the same key with the leaf after the one that signed, or another key at leaf 0, and nothing else. After the last leaf, the key must change (`TreeExhausted`).
- **Listed once.** An account that takes a next key is listed once in an `Advance`, and signs over its own nonce, not a [nonce account](#nonce-accounts). Every `Verify` runs before the `Advance`, against the key as it was, so a second one would be the same key signing again; `Advance` refuses it (`KeyRotates`).

What the program cannot see is signing off chain. Never sign different authorizations with the same Winternitz key or XMSS leaf: once one of them lands the key or leaf is dead, but until then two signatures are public. The program does not check that a replacement key is fresh, so callers still manage key freshness and persistent signing state. Failed salt sampling and abandoned authorizations consume signing attempts too.

**A broadcast signature burns its key or leaf.** A signature is public the moment it leaves the signer, whether or not it lands. If the transaction then fails, expires (`valid_until`), or is dropped, the account still holds the same key, and signing a *different* digest with that Winternitz key or XMSS leaf hands an attacker two signatures under one leaf. With this scheme's target-sum encoding that makes a forgery feasible by grinding salts: for two random signatures under one leaf, a forgery takes about 2^45 Keccak-256 hashes (2^35 to 2^57 depending on the pair), within reach of a GPU farm, and each further signature makes it cheaper. So:

- After a signature is released, only rebroadcast those exact bytes. Never re-sign the same key or leaf for a changed or refreshed transaction.
- Persist the next key (Winternitz) or leaf counter (XMSS) *before* releasing a signature, not after it lands.
- Prefer `NEVER_EXPIRES` (or a generous `valid_until`) for these two schemes: an expiry that lapses before the signature lands strands the account, because the only fix is to re-sign. This is the opposite of the advice for Ed25519 and the others, and it has a cost: a transaction nobody lands can be held and submitted later, so use the longest window you can accept and revoke (move the nonce) if you give up on it.
- Neither program checks that `next_key` is fresh or, for Winternitz, well formed. Rotating back to an earlier key (A→B→A) is accepted, and for XMSS it reopens every leaf that key already used; a malformed `next_key` locks the account. Only the signer can choose `next_key`, because the digest covers it, but the signer's software must never reuse a retired key.
- XMSS leaf 255 can only be used as a rotation, never to keep the key.
- **Closing gives up the address.** `Close` and a `Withdraw` of every lamport work as for any account. The address comes from the first key, and anyone can create the account again: it then starts over at that key (and, for XMSS, at leaf 0) with a fresh nonce, so no advance signed before verifies. A Winternitz first key has already signed once, so the recreated account can never safely sign again. An XMSS key can keep signing from the leaves its signer has not used. Only a signer that kept its record of used keys and leaves may sign for a recreated account: signing from a lost or restored record would reuse a key or leaf.

Rotation and actions are atomic. If any instruction fails, the nonce and key changes roll back. Retain the signed authorization and rebroadcast it unchanged when the cause is resolved. A permanently failing action cannot be repaired by changing the transaction and reusing a Winternitz key; this integration has no separate recovery authorization. The Vector nonce prevents replay of successful transactions, but cannot prevent off-chain leaf reuse.

## Digest Construction
Every signer of an `Advance` approves the same message: every instruction of the transaction except the signers' `Verify`s, as the instructions sysvar holds them (each one's accounts with their signer and writable flags, its program and its data), and then the index of the `Advance`, which ends the sysvar. The `Advance`'s data is its discriminator and its one `valid_until` (a u64 LE slot, `u64::MAX` for none), so every signature covers the same expiry. Each signer's digest then adds its own nonce, address and next key:

```
message = SHA256(sysvar[start(0)..start(first Verify)] || sysvar[start(Advance)..])
digest  = SHA256(message || nonce || vector_address || next_key)
signed  = "vector:" || digest
```

`start(i)` is where instruction `i` starts in the sysvar. The sysvar's own header (the number of instructions and where each starts) is not hashed. The index fixes where the `Advance` sits, and `Advance` takes the instructions right before it as its `Verify`s, so the message fixes everything in the transaction but what those `Verify`s hold (see [What is signed, and what is not](#what-is-signed-and-what-is-not)).

Each signer signs its own `signed`: the shared message, then its account's current nonce, address and next key (empty for a key that never changes), behind the prefix `vector:`.

**Why the prefix.** A key never signs a bare 32-byte hash. Without the prefix, anything that gets a wallet to sign 32 bytes (a login challenge, a hex nonce, another protocol's hash) would be a valid authorization over a digest the attacker chose, and a hardware wallet's "sign message" would show opaque hex. With it, a signature made for another purpose is not an `Advance` authorization, and a wallet shows `vector:` first. Ed25519 signs the 39 bytes directly; plain secp256k1 signs their SHA-256; EIP-191 is `personal_sign` of the 39 bytes; ML-DSA-44 and Falcon-512 sign the 39 bytes as their message; Winternitz and XMSS, which sign a fixed 32 bytes, sign their SHA-256.

**Expiry.** One `valid_until` is the `Advance`'s data, for every signer. `Advance` fails with `Expired` once the slot is past it. The message covers it, so every signature does: a relayer cannot extend it, and no signer can extend it for the others by signing again alone. Changing it needs every signer to sign again. A signed transaction that fails on chain does not move the nonce (the whole transaction rolls back), so without an expiry its signed bytes stay a valid authorization: whoever sees them can submit them again later, with their own fee payer. Set `valid_until` on anything signed in advance (Winternitz and XMSS are the exception: see [Key rotation](#key-rotation)), and move the nonce (see [Unilateral revocation](#unilateral-revocation)) to cancel one that has none.

### Several Signers
One `Advance` takes any number of signers, of any verifiers, with their `Verify`s right before it in the same order:

```
Verify_i  accounts: [vector_i, message]          // the same message in each
Advance   accounts: [vector_1, ..., vector_n, instructions_sysvar]
          data:     [0, valid_until (u64 LE)]
```

Any vector may be followed by one of its [nonce accounts](#nonce-accounts), which its `Verify` then names too; its signature is then over `SHA256(that account's nonce || the vector's nonce)`, and only the nonce account moves.

A next key is present only for an account whose key rotates (Winternitz, XMSS).

`Advance` counts its signers (every account that is not a nonce account), takes that many instructions before it as their `Verify`s, checks each against its account, and advances each nonce. An account listed twice is advanced twice, with a `Verify` for each. Every `Verify` runs before the `Advance`, so both are over the nonce as it was: one digest and one signature, and the nonce then moves twice. Because each digest is over the whole transaction, every signer approves everything in it, including what the other accounts do. A `Passthrough` is authorised when an earlier `Advance` lists its account; listing an account is only possible with its signature. The `Passthrough` looks for the transaction's first `Advance` before it, wherever a wallet put it. Only one `Advance` can land in a transaction: each one's message covers the other's `Verify`s, which name the other's message, so neither can be computed first.

A one-time key (Winternitz, XMSS) should sign last: its signature only lands if every other signer's does, and it must not be used for a second message.

## Instruction Set
Each instruction of the Vector program starts with its discriminator byte.

| Disc | Name        | Top-Level Callable? | Authorisation                                |
|------|-------------|---------------------|----------------------------------------------|
| `0`  | Advance     | **only** top-level (CPI guarded) | each account's verifier, in the `Verify` before it, over the canonical digest |
| `1`  | Passthrough | **only** top-level (CPI guarded) | the first Advance, earlier, lists every signer |
| `2`  | Initialize  | yes | payer funds creation; anyone can, for any verifier and key |
| `3`  | Withdraw    | only via Passthrough reentry | inherited from the authorising Advance       |
| `4`  | Close       | only via Passthrough reentry | inherited from the authorising Advance; with a third account, closes that nonce account of the vector |
| `5`  | InitializeNonce | yes | the nonce account signs, as it does its `CreateAccount`; the vector must exist |

`Advance` carries one `valid_until` and nothing else — its handler checks the expiry, checks each account's `Verify`, installs the digest as the next nonce (and the next key), and rejects any other data. CPIs under the PDA's signer seeds go in a separate top-level `Passthrough` instruction, whose handler refuses to run unless the first `Advance`, earlier in the transaction, lists every account it signs for. `Close` and `Withdraw` are reachable as top-level instructions in name only — their handlers gate on `vector.is_signer()`, which can only be true when the instruction is reached as a CPI from `Passthrough` (which signs as the PDA via `invoke_signed`), and on the account being a vector account of the program: a nonce account, whose own keypair can sign, is not one. The user authorises any combination of close/withdraw/arbitrary CPIs by signing an `Advance` whose digest commits to the sibling `Passthrough`'s exact bytes. Winterwallet combines key advancement and CPIs in one instruction; Vector keeps `Advance` and `Passthrough` separate.

## Passthrough CPI
Vector acts as a narrow CPI gate in front of ordinary Solana execution. Its role is limited to verifying that the current transaction exactly matches the transaction that was signed offchain against the current Vector state. Once `Advance`'s check succeeds, a sibling top-level `Passthrough` instruction in the same transaction replays its embedded sub-instructions, taking its trailing accounts along with the embedded instruction data and performing CPI actions for the owner. The passthrough handler authorises itself by reading, from the instructions sysvar, the first `Advance` before it and checking it lists every signer — transaction atomicity guarantees that advance verified, or the whole transaction aborted.

After Passthrough CPI, the downstream instruction flow proceeds as normal. As Vector does not alter downstream semantics, it composes naturally with all existing Solana instruction patterns, including those that depend on temporary authority transfer or intra-transaction liquidity, such as flash loans.

Although `passthrough` only replays its own embedded sub-instructions, the message `advance` checks covers every top-level instruction in the hosting transaction but the `Verify`s — including the passthrough's data and account layout. Pre- and post-instructions placed alongside `advance` are committed to by the same signature even though Vector never executes them itself. This is what lets a compute-budget instruction, balance check, or memo coexist with a Vector-authorized payload without weakening the signer's authority — provided they are part of the buffer at signing time; a relayer cannot add them afterwards without invalidating the signature.

### Signers
```
accounts: [instructions_sysvar, vector_1, ..., vector_n, {program, accounts...}...]
data:     [1, n, system_1, ..., system_n, num_ixs, {num_accounts, data_len(u16), data}...]
```

One `Passthrough` signs for up to 16 accounts, each listed in the `Advance`: 16 is the runtime's limit on signers of one call. Each signs as its vector account (`system = 0`) or as its system PDA (`system = 1`); list an account twice to sign as both.

The vector account belongs to the program, so it cannot be the `from` of a System `Transfer`, or `Allocate` and `Assign` like a wallet. Each account therefore has a system PDA, `[vector address, system_bump]` under the program and owned by the System program; `find_system_pda` / `findSystemPda` derives it. The program derives it from the vector's address and stored `system_bump` (about 1,500 CUs), and never takes it from the caller.

For each sub-instruction in the passthrough payload, Vector promotes any account whose address matches one of its signers to `is_signer = true`, and signs with the seeds of those signers only, before invoking. This is what lets `Close`/`Withdraw` pass their `vector.is_signer()` gate when reached via re-entry, and lets arbitrary downstream programs treat the PDA as the signer for authority operations (e.g. SPL Token `set_authority`).

The program never allocates: it runs with pinocchio's `no_allocator!`, and every buffer is on the stack. A sub-instruction therefore takes at most 64 accounts, pinocchio's bound for a call built on the stack.

### Errors
A bad signature is `MissingRequiredSignature`, and every other standard `ProgramError` keeps its meaning. The program's own errors are `ProgramError::Custom(code)`, as `VectorError` in both SDKs:

| Code | Name | When |
|------|------|------|
| `0` | `NotTopLevel` | `Advance` or `Passthrough` ran inside another instruction |
| `1` | `NotAdvanced` | `Passthrough` found no earlier `Advance`, or the first one does not list a signer |
| `2` | `ForeignNonce` | `Advance`, `Close`: the nonce account belongs to another vector |
| `3` | `KeyRotates` | `Advance`: an account whose key changes (Winternitz, XMSS) is listed twice, or signs over a nonce account |
| `4` | `FreshNonce` | `Advance`, `Close`: the nonce account was created in this slot |
| `5` | `FreshVector` | `Close`: the vector account was created in this slot |
| `6` | `Expired` | `Advance`: the slot is past the transaction's `valid_until` |

A verifier program has its own codes, raised by its `Verify`: Winternitz `0` `KeyReused` (the next key is the key that just signed); XMSS `0` `LeafUsed` (the signature's leaf has signed before) and `1` `TreeExhausted` (the last leaf signed, and the key was not replaced).

## Security Model
The signer is authorizing a concrete transaction buffer, not a reusable nonce and not a partially specified intent. Since the signed message is reconstructed from the instruction sysvar onchain, any material change to the transaction changes the digest and invalidates the signature.

This sharply limits relayer authority. A relayer cannot swap programs, rewrite accounts, alter amounts, or append alternative logic while preserving validity. Its role is limited to transport and fee payment.

What the signature does not cover, and whom an account trusts, is in [What is signed, and what is not](#what-is-signed-and-what-is-not) and [Trust](#trust).

`Advance` is CPI-guarded (rejects any non-top-level invocation) so a parent program cannot rewrite the sysvar layout the signature was bound to. `Close` and `Withdraw` rely on the runtime's lamport-mutation rules: only the program that owns an account can decrease its balance, so even if an attacker manufactured an `is_signer = true` account, they could not drain a vector PDA they don't own.

## Privacy
Vector never materializes the authorized transaction buffer onchain ahead of execution. Signing is a purely computation over the `(nonce, address, transaction)` tuple. This means the contents of the transaction itself remain private until the moment a relayer pays to submit it.

This sets Vector apart from other onchain signing primitives which typically require onchain transaction buffer accounts — a smart scaling solution, but also an undesirable property for transactions revealing actionable economic data onchain long before it is executed.

## Nonce Progression
Vector advances state by reusing the same SHA-256 digest that was just verified as the next nonce:

```
next_nonce = SHA256(message || current_nonce || vector_address || next_key)
```

where `message` covers every instruction of the transaction but the `Verify`s, which hold the signatures. See [Initialization](#initialization) for the first nonce. Because `current_nonce` is itself an input to the hash, every nonce transition is a deterministic function of both the prior state and the exact transaction being authorized — there is no separate mixing pass.

The signature itself is not used as the state transition input, as ECDSA signatures contain a malleable per-signature ephemeral scalar. Tying the progression to the digest of the current nonce and the current authorized buffer ensures that state advancement is determined by the actual transaction being authorized.

## Invalidation and Forward Exposure
In a monotonically increasing counter-based nonce scheme, all future states are exposed at all times. This can cause security assumptions to break down in interesting, rarely thought about ways. Consider the following scenario:

1. At state N, remove 90% of liquidity from our vault.
2. At state N+1, place all remaining liquidity into escrow.
3. At state N+2, swap the escrowed amount for another token.

If these 3 transactions were securely presigned, but the transaction at state N were to later be replaced with an empty Vector advance instruction, the executed price of the swap in N+2 would be 90% worse.

Vector avoids this breakdown of security assumptions entirely by deriving each Vector state from the current state and the current executed transaction buffer hash. This means each later state depends on the exact prior chain of executions having occurred in order. A state analogous to N+2 cannot become valid unless N+1 has already occurred. Future states are therefore not independently valid, and belong to a deterministic hashchain of all potential midstates.

In addition to reducing exposure to such attacks from N+i to N+1, if at any point the immediate next state, or any chain of future states derived from it are believed to be compromised, it is sufficient to simply advance the Vector state with a single, inert transition. This invalidates every hypothetical future signature derived from the previous nonce, permanently orphaning the entire branch of potential future states.

## Transaction Expiration
A signature is otherwise valid until the Vector nonce advances. This means signatures revealed in transactions that failed due to transient conditions such as slippage could later become valid and be replayed. Furthermore, a malicious relayer could withold the transaction, waiting until conditions move in their favor, such as a stale quote, a shift in the market market or a liquidation threshold, before submitting.

The first mitigation is built in: every `Advance` carries one `valid_until` slot, which the message covers. `Advance` fails with `Expired` once the slot is past it, so a withheld or failed transaction dies on its own. `u64::MAX` means no expiry; use it only for what a kill-switch can cancel. The single-signer helpers of both SDKs take an optional `valid_until` / `validUntil`. Without one a signature never expires, and a failed transaction can be sent again until the account's nonce moves, so set one for anything that should not land late.

For deadlines `valid_until` cannot express, the other is a small timeout instruction placed as a top-level instruction alongside `advance`. Because the signature commits to every instruction but the `Verify`s, the timeout is part of the authorized buffer. A minimal program such as [sbpf-asm-timeout](https://github.com/deanmlittle/sbpf-asm-timeout) reads a deadline from its instruction data, reads the current slot or unix timestamp from the clock sysvar, and aborts if the deadline has passed. Any submission attempt after the deadline fails, invalidating the signature.

Beyond the slot, Vector stays unopinionated about expiration so users can compose with whatever deadline primitive suits their needs (unix-time-based, oracle-based) without bloating the core protocol.

## Relayers and EOAs
Vector constrains a relayer from modifying a user's transaction. It makes no attempt to eliminate the relayer's own trust and custody risks towards the user. Relayers may fail operationally even though Vector's transaction authorization remains intact.

This means that, while Vector is compatible with all EOAs, including those of relayers, it is up to relayers to protect themselves from all forms of operational risks, such as loss of funds, reassignment, or otherwise somehow becoming bricked.

One simple way to mitigate this is to require Vector users to place an ownership and balance check instruction at the end of their transaction. By knowing the balance of a relayer's EOA at the start of a transaction, it is sufficient to simply check that its balance has since increased or remains the same, and that it still belongs to the SystemProgram. This protects relayers by virtue of their right of refusal to sign.

## Account Layout

A Vector account is a PDA at `["vector", sha256(verifier || identity)]`, with a fixed 112-byte header followed by the identity: the key, as its verifier reads it.

```
nonce:    [u8; 32]  // offset   0 — current state nonce
seed:     [u8; 32]  // offset  32 — sha256 of the verifier and the identity the account was created with
verifier: [u8; 32]  // offset  64 — the program that checks its signatures
created:  u64       // offset  96 — the slot the account was created in
bump:     u8        // offset 104 — PDA bump seed
system_bump: u8     // offset 105 — bump of the account's system PDA
pad:      [u8; 6]   // offset 106
identity: [u8; N]   // offset 112
```

The system PDA is `[vector address, system_bump]` under the program and belongs to the System program. The header is a multiple of 8 bytes, as account data is aligned, so a verifier can read the identity in place (Falcon-512 reads its prepared key as 16-bit coefficients).

A nonce account is a keypair account, as a System nonce account is: 72 bytes, owned by the program:

```
nonce:   [u8; 32]  // offset  0 — the current nonce
vector:  [u8; 32]  // offset 32 — the vector account whose key signs over it
created: u64       // offset 64 — the slot it was created in
```

No vector account is as short as 72 bytes, so the program tells the two apart by length. Every instruction that acts for a vector loads it with one check: that it is the program's, holds a header, and names a verifier. Anyone can assign an account of zeros to the program; its verifier is then the zero address, which `Initialize` never stores, so it is not a vector account.

The seed is the SHA-256 of the verifier and the identity given to `Initialize`, for every verifier. It is stored so the account can sign as itself without re-deriving it. For Winternitz/XMSS it is the hash of the verifier and the first identity, also after rotation.

| Verifier    | Total Account Size | Identity Bytes (offset 112)                     |
|-------------|--------------------|-------------------------------------------------|
| Ed25519     | 144 B              | 32 B public key                                 |
| Secp256k1   | 145 B              | 33 B compressed public key                      |
| EIP-191     | 132 B              | 20 B Ethereum address                           |
| Falcon-512  | 1,136 B            | 1,024 B prepared public key                     |
| ML-DSA-44   | 20,656 B           | 20,544 B prepared public key                    |
| Winternitz  | 153 B              | 41 B current key                                |
| XMSS        | 157 B              | 41 B current key + 4 B next leaf                |

Two verifiers cannot share an address: the seed takes in the verifier, so the same key derives a different address under each. The header's verifier is what `Advance` checks each `Verify` against.

## Initialization
A Vector account is created via the `initialize` instruction. It allocates the `112 + identity_len` byte PDA.

```
accounts: [payer, vector, system_program]
data:     [2, verifier[32], identity]
```

It refuses the zero address as a verifier, and a `vector` that is not the address of this verifier and identity.
An address that already holds lamports can still be initialized: the payer
funds only the shortfall.

**An identity too long for a transaction** (ML-DSA-44's) is the data of a fourth account, the *source*, which its verifier filled:

```
accounts: [payer, vector, system_program, source]
data:     [2, verifier[32]]
```

The runtime lets an account grow by 10,240 bytes an instruction, so the same instruction is repeated, in one transaction, until the account holds the whole identity. The first creates the account, with the rent for all of it; each one checks that `sha256(verifier || source data)` is the seed of the address, and copies as much as fits. Nothing about the source is trusted or checked beyond that hash: the address commits to what it holds.

Until the whole identity is stored the account names no verifier (the field is zero), so it is not a vector account yet: nothing advances, acts for or closes it.

The identity is stored as given, and nothing checks it at `initialize`, for any verifier. The verifier reads it when it first signs: a key the verifier cannot read only strands the account of whoever registers it. Anyone can create the account of any key; only the key's holder can use it.

The initial nonce is set by the call that completes the account, entirely onchain, using the `sol_get_sysvar` syscall to read the most recent slot hash and height from the `SlotHashes` sysvar: `sha256(seed || latest_slot_entry)`. If an account is closed and the same identity is later re-initialized, the nonce differs, as the slot hash changes in every slot. The header records the slot that call landed in, and `Close` refuses the account in that slot (`FreshVector`), so an account is never closed and created again within one slot, and never starts from a nonce it held before.

## Closing and Partial Withdraw
`Close` empties the PDA's lamports into a `close_to` account; the runtime removes an account with no lamports at the end of the transaction. `Withdraw` moves a fixed amount of lamports out; the runtime refuses to leave the account below rent-exemption unless it leaves it empty. A Winternitz or XMSS account closes too, though created again it starts over at its first key (see [Key rotation](#key-rotation)).

Both instructions take only `[vector_pda, receiver]` as accounts and gate on `vector.is_signer()`. They are not directly callable: the user authorises them by embedding the close/withdraw sub-instruction in a `Passthrough` instruction and signing an `Advance` whose digest commits to it. The `Verify` checks the offchain signature and Advance advances the nonce; the sibling Passthrough then re-enters this program with the PDA promoted to signer — that re-entry is what trips the gate.

Because the signed digest commits to the entire transaction, the recipient and surrounding instructions are bound to the signature: a relayer cannot redirect the lamports or splice in extra top-level instructions without invalidating it.

## Client SDKs

### Rust (`vector-core`, `vector-adapter`)

The `vector-core` crate provides off-chain helpers for constructing Vector transactions, for any verifier. It depends on the program crate itself, so the program ID, the account header and the discriminators come from the program and cannot drift. It exposes `PROGRAM_ID` and the `Scheme` descriptor: a `verifier` address and `verify`, that verifier program's own check, for verifying offline. The `Scheme` constants (`ED25519`, `SECP256K1`, `EIP191`, `FALCON512`, `MLDSA44`, `WINTERNITZ`, `XMSS`), the verifier addresses (`ED25519_VERIFIER`, ...), identities, `initialize` builders and signers are in `vector-adapter`, one module per verifier:

- `find_vector_pda(&scheme, identity)` — derive the canonical Vector PDA (`["vector", sha256(verifier || identity)]`); `vector_seed` is that hash. `find_system_pda(&vector)` — the account's system PDA.
- `create_initialize_instruction(payer, &scheme, identity)` — generic init-instruction builder. `create_initialize_from_instructions(payer, &scheme, identity, source)` — the instructions for an identity that is the data of a source account. In `vector-adapter`, `create_initialize_ed25519(payer, pubkey)` / `create_initialize_secp256k1_ecdsa(payer, compressed_pubkey)` / `create_initialize_secp256k1_eip191(payer, eth_addr)` / `create_initialize_falcon512(payer, wire_pubkey)` / `create_initialize_winternitz(payer, public_key)` / `create_initialize_xmss(payer, public_key)` — convenience wrappers; each returns one instruction. `create_initialize_mldsa44(payer, scratch, lamports, public_key) -> Vec<Instruction>` returns the six of [its one transaction](#ml-dsa-44).
- `create_advance_instructions(&scheme, identity, &message, signature, valid_until)` — the `Verify` and the `Advance` of one signer, from the advance's message and the signature over the signer's digest of it. `valid_until` is an `Option<u64>`, `None` for no expiry (`expiry(valid_until)` is the slot the `Advance` carries). For Winternitz and XMSS use `create_rotating_advance_instructions(&scheme, identity, next_key, &message, signature, valid_until)`. `create_multi_advance_instructions(valid_until, &message, &[(signer, signature)])` does the same for several signers; the first argument is the one `valid_until` for all of them (`NEVER_EXPIRES` for none). A signer is an `AdvanceSigner { scheme, identity, nonce_account, next_key }` (`AdvanceSigner::new(&scheme, identity)` leaves the last two empty): `nonce_account` names the nonce account it signs over. `create_verify_instruction(&signer, &message, signature)` and `create_advance_instruction(valid_until, &signers)` build each instruction alone.
- `create_passthrough_instruction(&scheme, identity, sub_ixs)` — assemble the passthrough instruction that replays `sub_ixs` under the PDA's signer seeds; include it among the pre/post instructions so the digest commits to it. `create_system_passthrough_instruction` signs as the system PDA; `create_multi_passthrough_instruction(&[PassthroughSigner::vector(&scheme, identity), PassthroughSigner::system(..)], sub_ixs)` signs for several.
- `create_close_subinstruction(&scheme, identity, close_to)` / `create_withdraw_subinstruction(&scheme, identity, receiver, lamports)` — sub-instruction builders for embedding inside a `passthrough` payload.
- `advance_vector_digest(&scheme, nonce, identity, pre, post, fee_payer, valid_until)` — `(message, digest)`: the message, which goes in the instructions, and the digest the key signs; the `Verify` and the `Advance` go after `pre`. For Winternitz and XMSS use `rotating_advance_vector_digest`. With several signers, compute `advance_message(valid_until, &signers, pre, post, fee_payer)` once, then `signer_digest(&message, nonce, &vector, next_key)` for each. A key signs `signed(&digest)`, which is `"vector:" || digest` (`SIGNED_PREFIX`).
- `sign_advance_instructions_ed25519(signing_key, nonce, pre, post, fee_payer, valid_until)` / `sign_advance_instructions_secp256k1_ecdsa(...)` (64-byte sig) / `sign_advance_instructions_secp256k1_eip191(...)` (envelope, 65-byte sig) (`vector-adapter`) — sign, and return the `Verify` and the `Advance`.
- `signed_nonce(&nonce, &vector_nonce)` / `create_initialize_nonce_instruction(&nonce_account, &vector)` / `create_close_nonce_subinstruction(&scheme, identity, &nonce_account, &close_to)` / `NonceAccount::LEN` — nonce accounts.
- `verify_advance(valid_until, &[AdvanceEntry], pre, post, fee_payer, slot)` — verify every signer of an advance fully offline with each verifier program's own check: several signers, nonce accounts (`SignerNonce::Account { account, vector }`), expiry (against `slot`), and `AdvanceEntry::current_key` where the check's key is not the identity (a rotated Winternitz/XMSS key). Returns each signer's digest (= its next nonce). `verify_advance_signature(AdvanceSigner::new(&scheme, identity), nonce, pre, post, fee_payer, signature, valid_until)` is the one-signer shorthand. See [Offline verification](#offline-verification).
- `ed25519_pubkey` / `secp256k1_compressed_pubkey` / `secp256k1_eip191_eth_address` / `eip191_envelope_hash(digest)` / `falcon512_identity(wire_pubkey)` / `mldsa44_identity(public_key)` / `xmss_identity(public_key)` / `xmss_next_key(public_key, next_leaf)` (`vector-adapter`) — identity/envelope utilities.

Falcon-512, ML-DSA-44, Winternitz and XMSS signing are intentionally left to the caller (the verifier crates are verify-only) — pair with an external signer such as `pqcrypto-falcon` or `fips204` (empty context), sign `signed(&digest)` (its SHA-256 for Winternitz and XMSS), and feed the message and the signature into `create_advance_instructions` (Falcon-512: zero-padded to `FALCON512_SIGNATURE_LEN`).

### TypeScript (`@blueshift-gg/vector`)

The TypeScript SDK mirrors the Rust SDK and exposes the same `Scheme` objects (`ED25519`, `EIP191`, `FALCON512`, `MLDSA44`, `SECP256K1`, `WINTERNITZ`, `XMSS`) and verifier addresses (`ED25519_VERIFIER`, ...):

- `findVectorPda(scheme, identity)` — derive the canonical Vector PDA; `vectorSeed` is its hash. `findSystemPda(vector)` — the account's system PDA.
- `fetchVectorAccount(connection, scheme, identity)` — fetch and deserialize the account (`VECTOR_HEADER_LEN` is 112; `created` is the slot it was created in).
- `createInitializeInstruction(payer, scheme, identity)` — generic init builder. `createInitializeFromInstructions(payer, scheme, identity, source)` — the instructions for an identity that is the data of a source account. `createInitializeEd25519(payer, pubkey)` / `createInitializeSecp256k1(payer, compressedPubkey)` / `createInitializeEip191(payer, ethAddress)` / `createInitializeFalcon512(payer, wirePubkey)` / `createInitializeWinternitz(payer, publicKey)` / `createInitializeXmss(payer, publicKey)` — convenience wrappers; each returns one instruction. `createInitializeMlDsa44(payer, scratch, lamports, publicKey)` returns the six of [its one transaction](#ml-dsa-44).
- `createAdvanceInstructions(scheme, identity, message, signature)` — the `Verify` and the `Advance` of one signer, from the advance's message and the signature over the signer's digest of it. For Winternitz and XMSS use `createRotatingAdvanceInstructions(scheme, identity, nextKey, message, signature)`. `createMultiAdvanceInstructions(message, [{ scheme, identity, nonceAccount?, nextKey?, signature }])` does the same for several signers. `createVerifyInstruction(signer, message, signature)` and `createAdvanceInstruction(signers)` build each instruction alone.
- `createPassthroughInstruction(scheme, identity, subIxs)` — assemble the passthrough instruction that replays `subIxs` under the PDA's signer seeds; include it among the pre/post instructions so the digest commits to it. `createSystemPassthroughInstruction` signs as the system PDA; `createMultiPassthroughInstruction([{ scheme, identity, system? }], subIxs)` signs for several.
- `createCloseSubinstruction(scheme, identity, closeTo)` / `createWithdrawSubinstruction(scheme, identity, receiver, lamports)` — sub-instruction builders.
- `advanceVectorDigest(scheme, nonce, identity, pre, post, feePayer?)` — `{ message, digest }`: the message, which goes in the instructions, and the digest the key signs. For Winternitz and XMSS use `rotatingAdvanceVectorDigest`. With several signers, `advanceMessage([{ scheme, identity, nextKey? }], pre, post, feePayer?)` once, then `signerDigest(message, nonce, vector, { nextKey? })` for each. `transactionMessage(instructions, advanceIndex, signers, feePayer?)` is the message of an assembled transaction.
- `signAdvanceInstructionsEd25519(signingKey, nonce, pre, post, feePayer?)` — sign with Ed25519, and return the `Verify` and the `Advance`.
- `signAdvanceInstructionsEip191(privateKey, nonce, pre, post, feePayer?)` — sign with EIP-191 secp256k1.
- `signAdvanceInstructionsSecp256k1(privateKey, nonce, pre, post, feePayer?)` — sign with plain secp256k1 ECDSA.
- `signAdvanceInstructionsFalcon512(keypair, nonce, pre, post, feePayer?)` — sign with Falcon-512 (post-quantum) via [`@noble/post-quantum/falcon.js`](https://github.com/paulmillr/noble-post-quantum); plus `falcon512Keygen`, `falcon512Identity(wirePubkey)`.
- `signAdvanceInstructionsMlDsa44(keypair, nonce, pre, post, feePayer?)` — sign with ML-DSA-44 (FIPS 204, post-quantum) via `@noble/post-quantum/ml-dsa.js`, empty context. Plus `mldsa44Keygen`, `mldsa44Identity(publicKey)`.
- `signAdvanceInstructionsWinternitz(signer, identity, nonce, nextKey, pre, post, feePayer?)` / `signAdvanceInstructionsXmss(...)` — sign with a caller's persistent signer (see [Key rotation](#key-rotation)); plus `xmssIdentity(publicKey)`, `xmssNextKey(publicKey, nextLeaf)`.
- `signDigestEd25519(key, digest)` / `signDigestSecp256k1` / `signDigestEip191` / `signDigestFalcon512` / `signDigestMlDsa44` / `signDigestWinternitz` / `signDigestXmss` — sign one signer's `signerDigest` and return the signature, for an advance with several signers: pass the message and the signatures to `createMultiAdvanceInstructions`.
- `signedNonce(nonce, vectorNonce)` / `createInitializeNonceInstruction(nonceAccount, vector)` / `createCloseSubinstruction(scheme, identity, closeTo, nonceAccount?)` / `NONCE_ACCOUNT_LEN` / `NonceAccount.fromAccountData(data)` / `fetchNonceAccount(connection, nonceAccount)` — nonce accounts.
- `verifyAdvanceSignature({ scheme, identity, nonceAccount?, current? }, nonce, pre, post, signature, feePayer?)` — verify an advance signature fully offline, for every scheme. `current` is what the scheme's check takes as the key when that is not the identity: for Winternitz and XMSS what the account stores now, for ML-DSA-44 the public key. The programs' rules apply (`RejectedError` with `KeyRotates`, `KeyReused`, `LeafUsed` or `TreeExhausted`). Returns the digest (= next nonce) or throws a named error.
- `verifyAdvanceTransaction({ transaction, vectors, nonceAccounts?, feePayer?, slot? })` — verify every signer of an assembled transaction (a V1 `VersionedTransaction` or legacy `Transaction`, the bytes of either, or its instructions): finds the `Advance` and the `Verify`s before it, parses each signer including a nonce account listed after its vector, recomputes the message and each digest, checks each `Verify` is on its signer's accounts, and returns per-signer `{ ok, error, digest, validUntil, .. }`. Pass `slot` to refuse an expired signature.
- `createV1Transaction({ feePayer, instructions, recentBlockhash, limits? })` — the unsigned V1 transaction to send (`await tx.sign([feePayer])`), with `DEFAULT_V1_LIMITS` (1,400,000 compute units, 64 MiB of loaded account data) unless `limits` says otherwise. `verifyAdvanceTransaction` takes it, or its bytes, as well.
- Every sign, digest and builder function takes an optional trailing `validUntil` (default `NEVER_EXPIRES`); keys sign `signedMessage(digest)`, which is `"vector:" || digest` (`signedDigest` for Winternitz and XMSS). Requires `@solana/web3.js` ^3.2.1 as a peer dependency; the SDK runs in Node and browsers.
- `ed25519Identity(privateKey)` / `eip191EthAddress(privateKey)` / `secp256k1CompressedPubkey(privateKey)` / `eip191EnvelopeHash(digest)` — key/envelope utilities.

The TypeScript SDK implements signing for Ed25519, EIP-191, Secp256k1, Falcon-512 and ML-DSA-44, and takes a caller's persistent signer for Winternitz and XMSS (see [Key rotation](#key-rotation)); it verifies all seven, with [`@blueshift-gg/solana-winternitz`](https://www.npmjs.com/package/@blueshift-gg/solana-winternitz) and [`@blueshift-gg/solana-xmss`](https://www.npmjs.com/package/@blueshift-gg/solana-xmss) for the hash-based two. Falcon-512 uses `@noble/post-quantum`'s compressed detached signature zero-padded to the 666-byte wire format `solana-falcon512` reads. The plain Secp256k1 scheme uses [`@noble/curves/secp256k1`](https://github.com/paulmillr/noble-curves) `secp256k1.sign(...).toBytes("compact")` for the 64-byte `(r, s)` wire form.

Each scheme is its own importable entrypoint (the npm feature-flag analogue) so a consumer only pulls the crypto it uses: `import { signAdvanceInstructionsFalcon512 } from "@blueshift-gg/vector/falcon512"` (Falcon + PQ lib only), `"@blueshift-gg/vector/mldsa44"` likewise vs `import { ... } from "@blueshift-gg/vector"` (everything).

The signed digest doubles as the next on-chain nonce, so a successful advance always replaces `nonce` with the digest that authorized it.

## Operational Patterns

Everything below is native protocol behaviour — no extra programs or formats. The building blocks are the digest (`SHA256(message || nonce || vector_address || next_key)`, over a message that covers `valid_until`), digest-as-next-nonce progression, and the fact that each nonce, a vector's own or a nonce account's, has exactly one outstanding value.

### Offline verification

Both SDKs ship a verify function that recomputes the digest from the full instruction layout and checks the signature as the on-chain program will — no RPC. The Rust one runs each verifier program's own check, with `sol_secp256k1_recover` as the runtime implements it, so it cannot disagree with the chain. The TypeScript one verifies with `@noble`, and shares its digest pins and `fixtures/program.json` with the Rust tests. A PASS means the transaction will verify on-chain against the same nonce; the returned digest is the account's next nonce.

```rust
use vector_adapter::ED25519;
use vector_core::{verify_advance_signature, AdvanceSigner};

let next_nonce = verify_advance_signature(
    AdvanceSigner::new(&ED25519, &pubkey), &nonce, &pre_ixs, &post_ixs, None, signature, None,
)?;
```

The fee payer affects the digest only when its key appears in a committed instruction: message-level flag promotion then folds it in as a writable signer.

### Nonce accounts

A vector account holds one nonce, so the transactions signed over it run one at a time. For more in flight at once, give the vector nonce accounts: each is a nonce of its own, and a chain of its own, while the vector account still signs, holds the funds and is the authority. One key, many nonce accounts.

- **Create.** As with the System program: a System `CreateAccount` of `NONCE_ACCOUNT_LEN` bytes assigned to Vector, then `InitializeNonce`, both signed by the new account's keypair, so no one can initialize it in between. Anyone can pay for one, for any vector: only the vector's key can advance or close it. Its first nonce is `SHA256("nonce" || address || latest slot hash)`, as a vector's takes in the slot hash.
- **Sign over one.** List it right after its vector in the `Advance` (`AdvanceSigner { nonce_account: Some(address), .. }` / `{ nonceAccount }`). The signer signs over `SHA256(nonce account's nonce || vector's own nonce)` (`signed_nonce` / `signedNonce`) in place of a nonce; the digest is otherwise unchanged. Its `Verify` names it too. The message covers the `Advance`'s account list, so a signature over one nonce account cannot be moved to another. Landing it moves that account's nonce only.
- **In any order.** Transactions over different nonce accounts land, fail and retry independently. Over one nonce account they stay ordered, with the same chain and pre-signing as the vector's own nonce, while the vector's own nonce stays put.
- **Cancel everything.** Move the vector's own nonce: its `Verify` and an `Advance`, with nothing else in their transaction. Every signature outstanding over the vector or any of its nonce accounts dies, since each took in that nonce. The nonce accounts themselves do not move; sign over their new `signed_nonce`.
- **Not in its creation slot.** `Advance` and `Close` refuse a nonce account in the slot it was created in (`FreshNonce`). So an account closed and created again starts from a slot hash it never had, and never holds a nonce it held before.
- **Close.** `Close` inside a `Passthrough`, with the nonce account as a third account, sends its lamports to the receiver and removes it. `create_close_nonce_subinstruction` / `createCloseSubinstruction` build it.
- **Not for Winternitz or XMSS.** Two nonces in flight would be two signatures by one key, so `Advance` refuses a next key signed over a nonce account (`KeyRotates`), and those two always carry one.

### Unilateral revocation

An `advance` with empty pre/post instructions is an inert transition: it checks its `Verify`, installs the next nonce, and does nothing else. Signed at the outstanding nonce, it is a kill-switch — landing it orphans every signature derived from that nonce (see [Invalidation and Forward Exposure](#invalidation-and-forward-exposure)). Pre-sign the inert advance in the same session as the transactions it guards; broadcasting it later requires no further access to the key.

Both SDKs ship this as sugar over the advance signers: `sign_revocation_instructions_ed25519(key, nonce, valid_until)` (Rust), `signRevocationInstructionsEd25519(key, nonce, validUntil?)` / `Secp256k1` / `Eip191` (TypeScript), plus `revocation_digest(scheme, nonce, identity, valid_until)` / `revocationDigest(...)` for the message and digest they commit to. Verifying one is just the ordinary advance verifier with empty pre/post. The digest commits to the broadcasting transaction's instructions sysvar, so the revocation must be broadcast as a transaction containing **only** the `Verify` and the advance — adding so much as a compute-budget ix afterwards invalidates the signature. For any other scheme, sign an advance with empty pre and post instructions.

### Ordered pre-signing

The digest returned at sign time **is** the nonce after that advance lands, so a chain of dependent transactions can be pre-signed in one session: sign transaction 1 against the current nonce, transaction 2 against transaction 1's digest, and so on. The chain can only execute in order — transaction 2 cannot become valid until transaction 1 has landed — and an inert advance signed at any link's nonce severs the chain from that point.

## Build

Build each program with `cargo build-sbf --arch v0 --manifest-path programs/<name>/Cargo.toml`: `vector`, and the verifiers `ed25519`, `secp256k1`, `eip191`, `falcon512`, `mldsa44`, `winternitz` and `xmss`. The Vector program is 37,800 bytes. The `--arch v0` matters from `cargo-build-sbf` 4.4 on, which builds SBPF v3 by default: dependencies call `sol_sha256`, `sol_keccak256`, `sol_curve_multiscalar_mul` and `sol_secp256k1_recover` as dynamic syscalls, which a v3 build does not link. None is deployed.

## License
MIT
