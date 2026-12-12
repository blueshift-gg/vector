# Vector
Vector is a Solana primitive for offchain transaction signing: it lets an account be controlled by a key of any signing scheme, including ones Solana does not verify natively, and protects what that key signs against replay, with an optional expiry and without durable nonces.

It guarantees one thing: an account acts only if its key approved this exact transaction, once. That is two questions, and two programs answer them:

1. **Did this key sign this message?** The account's *verifier program* answers. It knows one signing scheme, and takes the message as 32 bytes: it knows nothing about transactions or nonces.
2. **Is that message this transaction, at the accounts' nonces?** Vector answers. It knows transactions, moves the nonces, and holds no cryptography.

Both run as top-level instructions of one transaction, and neither calls the other. The verifier's `Verify` goes right before Vector's `Advance`. A transaction lands whole or not at all, so if `Advance` succeeded, the `Verify` before it did too.

```mermaid
sequenceDiagram
    participant S as Signer, offchain
    participant R as Relayer
    participant V as Verifier program
    participant P as Vector program
    S->>S: message = SHA256(the transaction without the Verifys)
    S->>S: message = SHA256(message, nonce, next key), for each signer
    S->>R: signature over vector: message
    R->>V: Verify (vector account, message, next key, signature)
    V->>V: the signature is the stored key's over the message
    R->>P: Advance (vector account, valid_until)
    P->>P: the instruction before is this account's verifier, on this account
    P->>P: and on the message this transaction and the nonces make
    P->>P: nonce = message, key = next key
```

A scheme is a verifier program: Ed25519, plain secp256k1 ECDSA, Ethereum (EIP-191), and the post-quantum ML-DSA-44, Falcon-512, Winternitz and XMSS each have one (see [Verifiers](#verifiers)). One Vector program holds every account, and all of them share the account header and authorization flow. Winternitz and XMSS additionally rotate their key and require persistent signing state.

## Execution Model
A Vector authorization flow proceeds as follows:

1. A transaction is constructed offchain.
2. Every instruction in it except the signers' `Verify`s is SHA-256 hashed, as the instructions sysvar will hold them, and then each signer's current nonce and next key are hashed in, in order. The result is the message. It covers the `Advance`, and so its expiry slot.
3. Each signer signs `"vector:" || message` offchain: the same 32 bytes for every signer.
4. The transaction is submitted onchain, with one `Verify` per signer right before the `Advance`. Each names the message as an account: an address, with no account there.
5. Each `Verify` fails unless its signature is the account's key's over `"vector:" || message`.
6. `Advance` checks the transaction has not expired, recomputes the message from the instructions sysvar and the nonces the accounts hold, and fails unless each signer's `Verify` is on that message and on the signer's account.

If both succeed, Vector installs that same message as the next nonce of every signer, creating a history-based hashchain. Any CPIs the signers authorized run in a sibling top-level `Passthrough` instruction in the same transaction (see [Passthrough CPI](#passthrough-cpi)); the message commits to its exact bytes.

Pre-hashing with SHA-256 keeps the input handed to the verifier constant-sized regardless of how large the hosting transaction is, which dramatically reduces the work performed inside signature verification.

The fee payer or relayer is therefore not entrusted with authority over transaction contents at any time, as they are unable to alter the authorized transaction buffer without invalidating its corresponding signature.

### What a `Verify` carries
One signer's part of an advance:

```
accounts: [vector, message, ...]               // read-only
data:     0 || signature
          1 || next_key || signature           // next_key is as long as the stored key
```

The message is what the key signed, as the address of an account: no account is there. Every signer's `Verify` names the same address, so a transaction holds those 32 bytes once, however many sign. Vector looks at those two accounts only; any after them are the verifier's own.

The verifier reads the key from the vector account and fails unless the signature is that key's over `"vector:" || message` (and, for a key that rotates, unless the next key is allowed). It reads no nonce and hashes no transaction: the message is given. It writes nothing and needs no signer.

### What `Advance` checks
A `Verify` alone proves nothing: it says a key signed some 32 bytes. `Advance` gives it meaning. It hashes the transaction once, then hashes in, for each account it lists, the nonce that account signs over (its own, or with a [nonce account](#nonce-accounts) listed after it, `SHA256(that account's nonce || its own)`) and what its `Verify` holds before the signature. The result is the message. It checks that:

- the transaction has not expired (`valid_until`);
- the instructions right before it are its signers' `Verify`s, one each, in order;
- each is an instruction of the verifier program the account names;
- each has the account as its first account and the message as its second, read-only.

Then it stores the message as every signer's nonce (the nonce account's, for a signer over one), and stores each next key, which it reads from the `Verify`'s data, as that account's key.

### What is signed, and what is not
The message covers every instruction of the transaction except those `Verify`s, exactly as the instructions sysvar holds them, the index of the `Advance`, every signer's nonce, and every signer's next key. See [Message Construction](#message-construction).

Of a `Verify`, the message covers the data before the signature: whether there is a next key, and that key. The rest is not signed, and cannot be: a signature does not cover itself, and the message cannot cover an instruction that names it. That is safe because of what the two programs check:

- **The message.** `Advance` computes it, and refuses a `Verify` on another address, or one that marks it writable: no other instruction names it, so no signature covers its flags.
- **The vector account.** `Advance` refuses a `Verify` whose first account is not the one it advances.
- **The program.** `Advance` checks it against the verifier the account names.
- **The signature.** The verifier checks it. Another valid signature over the same message is the same approval.
- **Any further account.** Vector ignores it, and nobody signed it: anyone can add, remove or change one. A verifier that reads one validates it itself. None of the seven here does, so one added to their `Verify` changes nothing.

### Trust
An account trusts its verifier program, and whoever can upgrade it: a verifier that accepts a bad signature gives the account away, and Vector cannot tell. The verifier is part of the account's address, so it never changes. Vector keeps no list of verifiers and trusts none: a bad verifier harms only the accounts that name it.

## Transactions

Vector transactions are [V1 transactions](https://solana.com/upgrades/larger-transaction-sizes) (SIMD-0385, live on mainnet since epoch 1035), and both the SDK and the tests build them by default. A V1 transaction may be 4,096 bytes, which ML-DSA-44's key and signature, an XMSS `Verify` (1,082 bytes of signature and next key) and an `Advance` with several signers need; a legacy transaction stops at 1,232. The program reads only the instructions sysvar, so it accepts any format: a legacy transaction works where it fits, with its limits set by Compute Budget instructions that the message then covers.

A V1 transaction carries its limits in the message: compute units, loaded account data, heap and priority fee. They are not instructions, so they are not in the instructions sysvar and no Vector signer signs them: whoever submits the transaction can set them without new signatures. A V1 transaction gets nothing for a limit it leaves out, not even enough loaded data to load the program. `createV1Transaction` sets the most a transaction may request (1,400,000 compute units, 64 MiB of account data) unless told otherwise; tighter limits help a leader schedule it. V1 transactions take no address lookup tables. Local tests need Agave 4.2.2 or later (`solana-test-validator` included).

## Verifiers

Vector is one program, `vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV`, for every signing scheme. It checks no signature. It lives in [`programs/vector`](programs/vector/), with one file per instruction in [`src/instructions`](programs/vector/src/instructions/). A scheme is a verifier program in [`programs`](programs/), and an account names its verifier in its header and in its address. Adding a scheme is deploying a verifier: the Vector program does not change, and `Initialize` takes any verifier address but zero.

A verifier's instruction is `Verify`, with no discriminator (see [What a `Verify` carries](#what-a-verify-carries)). It reads the key at offset 112 of its first account, after the header. Only [ML-DSA-44](#ml-dsa-44) has two more, to prepare its key.

[`crates/verifier`](crates/verifier/) is the contract the two programs share (that offset, the `Verify`'s accounts and data, the `vector:` prefix) and the `Verify` handler every verifier runs: a new verifier program is its ID and one `verify(identity, entry)` function. [`sdk/rust`](sdk/rust/) (`solana-vector-sdk`) is Vector's client side: its address, its accounts, the builders and the message. It knows no verifier: each has its address and lengths in a crate of its own, which the verifier program takes them from, and that address is all Vector's builders ask for. A verifier of yours is used exactly as these are.

| Verifier | Identity (the stored key) | Signature | Next key | What the key signs |
|----------|---------------------------|-----------|----------|--------------------|
| [Ed25519](programs/ed25519/) | 32-byte public key | 64 bytes `(R, s)` | none | `"vector:" \|\| message` |
| [Secp256k1](programs/secp256k1/) | 33-byte compressed pubkey | 64 bytes `(r, s)` | none | its SHA-256 |
| [EIP-191](programs/eip191/) | 20-byte ETH address | 65 bytes `(r, s, v)` | none | its EIP-191 envelope |
| [Falcon-512](programs/falcon512/) | 1,024-byte prepared pubkey | 666 bytes, zero-padded compressed | none | `"vector:" \|\| message` |
| [ML-DSA-44](programs/mldsa44/) | 1,312-byte public key, then 20,544 bytes prepared from it | 2,420 bytes | none | `"vector:" \|\| message` |
| [Winternitz](programs/winternitz/) | 41-byte current key | 849 bytes | the next 41-byte key | its SHA-256 |
| [XMSS](programs/xmss/) | 41-byte current key + 4 B next leaf | 1,037 bytes | the next key and leaf, 45 bytes | its SHA-256 |

Ed25519 and ML-DSA-44 are in audit, and neither is audited yet. The other five are unaudited.

The verifiers' program IDs in this repository are placeholders until they are deployed. The compute units are those of one signer's `Verify` and `Advance`, measured with Mollusk on local SBPF. They are approximate: the hashing grows with the transaction.

| Verifier | Program ID (placeholder) | `Verify` + `Advance` |
|----------|--------------------------|----------------------|
| Ed25519 | `7x4nUXXKCHCfg6zCM2eHXcBYFVs7kJWkWqVX5EAR3sNf` | 13.6K CU |
| Secp256k1 | `7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV` | 72.5K CU |
| EIP-191 | `2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3` | 26.6K CU |
| Falcon-512 | `EziKVYLrMyDsHi8TLtKD6LQEkwAEa8eyCrywGJAL2CfJ` | 180K CU |
| ML-DSA-44 | `8pDjwAqThtE93dqcF4oa9ijsnQyiZV7qBcTuqJ6Hh59x` | 262K CU |
| Winternitz | `9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv` | 38.7K CU, with a `Withdraw` |
| XMSS | `DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P` | 38.0K CU |

### Writing a verifier
A verifier is any program. Vector keeps no list of them: `Initialize` takes any verifier address but zero, and the seven here get no special treatment. A new one is a program ID and one function, `verify(identity, entry)`, on the [`solana-vector-verifier`](crates/verifier/) crate, which reads the accounts and hands over the key, the message, the next key and the signature. [`programs/winternitz`](programs/winternitz/) is the smallest example.

An account trusts its verifier, and whoever can upgrade it: a verifier that accepts a bad signature gives its accounts away. It cannot touch any other account. `Advance` takes a `Verify` only from the verifier the account names, and a verifier writes to no vector account.

What a verifier can do is bounded:

- **One question.** A verifier says whether the key in its first account signed `"vector:" ||` the address of its second. Nonces, expiry and the transaction are Vector's.
- **Its own accounts.** A `Verify` may take accounts after those two, such as a table the verifier reads. Vector ignores them and no signature covers them, so the verifier must validate each itself (its owner, its address, its contents) as it would any input from a stranger.
- **One instruction.** The next key and the signature travel in one instruction of one transaction, about 4 KB with everything else in it, and the check runs there, within the transaction's 1,400,000 compute units.
- **No state but the key.** A verifier writes nothing. The identity is all an account keeps for it, and only a next key of the same length replaces it.
- **`Expand`.** A verifier may add to the key an account is created with, once, as it is created. `Initialize` calls it with the vector account alone, read-only and with no data, and appends what it returns, at most 1,024 bytes of return data a call, until it returns nothing. So each answer is computed from the account as it is, and its length says how far along. A verifier that computes from the key checks first that the account was created with exactly that key (`solana_vector_verifier::created_with`): the first `Initialize` stores whatever it carries, so an account could hold the key and then bytes of its creator's choosing, which would read as an expansion under way. A verifier that adds nothing returns nothing, which `solana_vector_verifier::verify` does for it; ML-DSA-44's returns its prepared key (see [Initialization](#initialization)).

### Ed25519
A verifier program, [`programs/ed25519`](programs/ed25519/). The key is the signer's 32-byte Ed25519 public key, stored as given. The 64-byte `(R, s)` signature is verified directly over the 39 bytes `"vector:" || message`, with [`brine-ed25519`](https://github.com/zfedoran/brine-ed25519) and its `fast-sha512` feature. A key that is not a point of large order in its one canonical encoding never verifies: `brine-ed25519` refuses the eight points of small order, and the runtime refuses what does not decompress.

### Secp256k1 (plain ECDSA)
A standard secp256k1 ECDSA signer with sec1-compressed public keys. A verifier program, [`programs/secp256k1`](programs/secp256k1/). The key is the 33-byte compressed pubkey (`0x02`/`0x03` prefix + 32-byte x-coordinate). Signatures are 64 bytes `(r, s)` with no recovery byte; verification runs standard ECDSA via the [`solana-secp256k1-ecdsa`](https://crates.io/crates/solana-secp256k1-ecdsa) crate. `Initialize` stores the key as given; one that is not a compressed point of the curve never verifies.

This scheme is the natural fit for non-EIP-191 secp256k1 contexts (Bitcoin-style apps, generic crypto libraries) and pairs with anything producing standard ECDSA signatures.

### EIP-191 (Ethereum)
A verifier program, [`programs/eip191`](programs/eip191/). The key is the signer's 20-byte Ethereum address.

Signatures are 65 bytes: `r(32) || s(32) || v(1)`, where `v` is the ECDSA recovery ID, 0 to 3, or 27 more as wallets return it (27 or 28 in practice). Carrying `v` allows on-chain verification with a single `sol_secp256k1_recover` call.

Before signing and recovery, the 39 bytes `"vector:" || message` are wrapped in an EIP-191 personal-sign envelope:

```
signed_hash = keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || message)
```

This means any standard Ethereum wallet that supports `personal_sign` can produce valid Vector signatures. On-chain, the verifier applies the same EIP-191 wrapping before calling `secp256k1_recover`, then derives the Ethereum address via `keccak256(recovered_pubkey)[12..32]` and compares it against the stored address.

### Falcon-512
Vector supports the post-quantum [Falcon-512](https://falcon-sign.info/) lattice signature scheme through the verifier program in [`programs/falcon512`](programs/falcon512/), built on [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512). Falcon is not a NIST standard yet (FN-DSA is a draft).

**Reference.** The specification is [Falcon / FN-DSA](https://falcon-sign.info) (round 3, Falcon-512). `solana-falcon512` is a verify-only port; the reference implementation it is checked against is [PQClean](https://github.com/PQClean/PQClean)'s `falcon-512` (through `pqcrypto-falcon`, which signs in this repository's tests). Keys and signatures are made by a reference signer, never by Vector. The crate does not check that a public key came from real key generation, only that it parses, so a key nobody holds the secret to can be registered; that only strands the account of whoever registers it.

The key is the 897-byte wire pubkey. To keep verification cheap the account stores its *prepared* form (1024 bytes, with the forward NTT done), which the client computes and `Initialize` stores as given: `vector_falcon512::prepare` / `falcon512Identity` build it from the wire key. Nothing vouches for it at `Initialize`; `Verify` refuses a stored key with a coefficient out of range, every time, so a wrong one only strands the account of whoever registered it. An advance takes about 180K CU (it varies a little with the key and signature): set the transaction's compute limit to cover it and any other signers.

Falcon signatures are variable-length (compressed Huffman); the wire format zero-pads to 666 bytes so the signature length is constant.

### ML-DSA-44

A verifier program, [`programs/mldsa44`](programs/mldsa44/), for [ML-DSA-44 (FIPS 204)](https://csrc.nist.gov/pubs/fips/204/final) through [`solana-ml-dsa`](https://github.com/blueshift-gg/solana-ml-dsa), using SHAKE128/256 and an empty context. Rust callers supply signatures from an external signer; the TypeScript SDK uses Noble's `ml_dsa44`.

Verifying against the 1,312-byte public key expands it first, at about a million compute units. So the account stores the public key and then the key already expanded, its *prepared* form: 1,312 + 20,544 bytes, the second of which `Verify` reads in place. The account is the public key's: its address is that of the verifier and the 1,312 bytes. The verifier expands the key on chain, as the account is created, through its `Expand` (see [Writing a verifier](#writing-a-verifier)):

```
Vector.Initialize(public key)   creates the account; the verifier returns 8 polynomials
Vector.Initialize()             10 more: an account grows 10,240 bytes an instruction
Vector.Initialize()             the last 2, and the 64-byte hash of the public key
```

Each `Expand` computes one of the prepared key's twenty polynomials, 1,024 bytes, from the public key in the account, or the hash once all are there, after checking that the account was created with exactly that public key. `create_initialize_instructions` / `createInitializeInstructions` build the three instructions from the verifier, the key and the identity's length, for one transaction. They need not share one: until the last the account acts for no one, and anyone can send the rest (see [Initialization](#initialization)).

Nothing off chain computes the prepared key, and no one can store another: every byte after the public key is the verifier's answer about the bytes before it.

Registration takes about 1.15M CU, so a compute limit of 1,400,000, the default, and an advance about 262K CU. The account is 21,968 bytes, and its rent 0.154 SOL. Both need a [V1 transaction](#transactions), as every Vector transaction is by default.

### Winternitz and XMSS

Two verifier programs, [`programs/winternitz`](programs/winternitz/) and [`programs/xmss`](programs/xmss/). Winternitz uses [`solana-winternitz`](https://github.com/blueshift-gg/solana-winternitz) (DKKW25 target-sum Winternitz with Keccak-256), and XMSS uses [`solana-xmss`](https://github.com/blueshift-gg/solana-xmss), a generalized XMSS tree of those one-time keys. The one-time instance has an 849-byte signature; the height-8 XMSS instance has a 1,037-byte signature and 256 leaves. Both public keys are 41 bytes. This XMSS variant is not compatible with RFC 8391.

**Transaction size.** An XMSS `Verify` is over the 1,232-byte legacy limit on its own (its signature and next key are 1,082 bytes): it only fits a [V1 transaction](#transactions), the default.

What the account stores after its header changes with every advance: a Winternitz account stores the 41-byte key that signs next, and an XMSS account its key and the lowest leaf that may sign next (`key[41] || next_leaf (u32 LE)`).

The address does not change: `seed = sha256(verifier || first identity)` is in the header and in the address. So the key can change without moving the account or its assets and authorities. This separation also appears in [Winterwallet's account layout](https://github.com/blueshift-gg/winterwallet/blob/672fc6789b1532ee680f24842d235e0be8737b61/program/src/state.rs).

A Winternitz account's identity is its first public key, and an XMSS account's is `vector_xmss::identity` / `xmssIdentity` of its first public key (that key at leaf 0): keep using it for every instruction and message after rotation. Signing belongs to a persistent signer that records each leaf as used before it signs, such as the `SigningKey` of `@blueshift-gg/solana-winternitz/signer` or `@blueshift-gg/solana-xmss/signer` (Bun). The TypeScript SDK signs with one: pass `signMessageWinternitz` / `signMessageXmss`, bound to the signer, as the `sign` of `signAdvanceInstructions`, with the next key in the signer's entry. Sync an XMSS signer with the account's counter first (`signer.requireNextLeafAtLeast(nextLeaf)`). An XMSS advance that keeps its key names the leaf after the one that signs it: `xmss_next_key(key, signer.next_leaf() + 1)` / `xmssNextKey`.

### Key rotation

A `Verify` for a Winternitz or XMSS account carries what the account holds next, and the message covers it: the next Winternitz key, or the XMSS key and the lowest leaf that may sign next. Generate and persist a fresh signer, then authorize its public key with the current signer:

```text
Verify(next_public_key, current-key signature)   // on the vector account and the message
Advance
Passthrough([...actions])   // optional
```

`create_advance_instructions` / `createAdvanceInstructions` builds the first two for a signer with a `next_key` / `nextKey`, and `advance_message` / `advanceMessage` its message. `Advance` stores the next key in place of the current one; the address, seed and bump remain fixed. Rotation stays within the account's verifier.

The verifier makes a signature that lands use its key up:

- **Winternitz.** Every `Verify` carries a next key, and refuses the key that just signed as the next one (`KeyReused`). A Winternitz account that only co-signs needs nothing but its `Verify` and its place in the `Advance`.
- **XMSS.** The account stores the lowest leaf that may sign next. `Verify` refuses a lower leaf (`LeafUsed`); a signer may skip leaves. The next key is the same key with the leaf after the one that signed, or another key at leaf 0, and nothing else. After the last leaf, the key must change (`TreeExhausted`).
- **Over one nonce at a time.** Never sign with a one-time key over two nonces at once: the vector's own and a [nonce account](#nonce-accounts)'s, or two nonce accounts'. Each would be a second signature by the same key, and the program cannot see it: the first to land replaces the key, and until then both are public.

What the program cannot see is signing off chain. Never sign different authorizations with the same Winternitz key or XMSS leaf: once one of them lands the key or leaf is dead, but until then two signatures are public. The program does not check that a replacement key is fresh, so callers still manage key freshness and persistent signing state. Failed salt sampling and abandoned authorizations consume signing attempts too.

**A broadcast signature burns its key or leaf.** A signature is public the moment it leaves the signer, whether or not it lands. If the transaction then fails, expires (`valid_until`), or is dropped, the account still holds the same key, and signing a *different* message with that Winternitz key or XMSS leaf hands an attacker two signatures under one leaf. With this scheme's target-sum encoding that makes a forgery feasible by grinding salts: for two random signatures under one leaf, a forgery takes about 2^45 Keccak-256 hashes (2^35 to 2^57 depending on the pair), within reach of a GPU farm, and each further signature makes it cheaper. So:

- After a signature is released, only rebroadcast those exact bytes. Never re-sign the same key or leaf for a changed or refreshed transaction.
- Persist the next key (Winternitz) or leaf counter (XMSS) *before* releasing a signature, not after it lands.
- Prefer no expiry (or a generous `valid_until`) for these two schemes: an expiry that lapses before the signature lands strands the account, because the only fix is to re-sign. This is the opposite of the advice for Ed25519 and the others, and it has a cost: a transaction nobody lands can be held and submitted later, so use the longest window you can accept and revoke (move the nonce) if you give up on it.
- Neither program checks that `next_key` is fresh or, for Winternitz, well formed. Rotating back to an earlier key (A→B→A) is accepted, and for XMSS it reopens every leaf that key already used; a malformed `next_key` locks the account. Only the signer can choose `next_key`, because the message covers it, but the signer's software must never reuse a retired key.
- XMSS leaf 255 can only be used as a rotation, never to keep the key.
- **Closing gives up the address.** `Close` works as for any account. The address comes from the first key, and anyone can create the account again: it then starts over at that key (and, for XMSS, at leaf 0) with a fresh nonce, so no advance signed before verifies. A Winternitz first key has already signed once, so the recreated account can never safely sign again. An XMSS key can keep signing from the leaves its signer has not used. Only a signer that kept its record of used keys and leaves may sign for a recreated account: signing from a lost or restored record would reuse a key or leaf.

Rotation and actions are atomic. If any instruction fails, the nonce and key changes roll back. Retain the signed authorization and rebroadcast it unchanged when the cause is resolved. A permanently failing action cannot be repaired by changing the transaction and reusing a Winternitz key; this integration has no separate recovery authorization. The Vector nonce prevents replay of successful transactions, but cannot prevent off-chain leaf reuse.

## Message Construction
Every signer of an `Advance` signs the same message. It starts as the hash of every instruction of the transaction except the signers' `Verify`s, as the instructions sysvar holds them (each one's accounts with their signer and writable flags, its program and its data), and of the index of the `Advance`, which ends the sysvar. The `Advance`'s data is its discriminator and its one `valid_until` (a u64 LE slot, `u64::MAX` for none), so every signature covers the same expiry. Then each signer is hashed in, in order: the nonce it signs over, and what its `Verify` holds before the signature.

```
message = SHA256(sysvar[start(0)..start(first Verify)] || sysvar[start(Advance)..])
message = SHA256(message || nonce_i || 0)                 // for each signer i, in order
          SHA256(message || nonce_i || 1 || next_key_i)   // with a next key
signed  = "vector:" || message
```

`start(i)` is where instruction `i` starts in the sysvar. The sysvar's own header (the number of instructions and where each starts) is not hashed. `nonce_i` is the nonce the signer's account holds, or over a [nonce account](#nonce-accounts) `SHA256(that account's nonce || the vector's own)`. The index fixes where the `Advance` sits, and `Advance` takes the instructions right before it as its `Verify`s, so the message fixes everything in the transaction but the signatures and any further account of a `Verify` (see [What is signed, and what is not](#what-is-signed-and-what-is-not)).

Every signer signs the one `signed`: 39 bytes, the message behind the prefix `vector:`. `advance_message` / `advanceMessage` computes it.

**Why the prefix.** A key never signs a bare 32-byte hash. Without the prefix, anything that gets a wallet to sign 32 bytes (a login challenge, a hex nonce, another protocol's hash) would be a valid authorization over a message the attacker chose, and a hardware wallet's "sign message" would show opaque hex. With it, a signature made for another purpose is not an `Advance` authorization, and a wallet shows `vector:` first. Ed25519 signs the 39 bytes directly; plain secp256k1 signs their SHA-256; EIP-191 is `personal_sign` of the 39 bytes; ML-DSA-44 and Falcon-512 sign the 39 bytes as their message; Winternitz and XMSS, which sign a fixed 32 bytes, sign their SHA-256.

**Expiry.** One `valid_until` is the `Advance`'s data, for every signer. `Advance` fails with `Expired` once the slot is past it. The message covers it, so every signature does: a relayer cannot extend it, and no signer can extend it for the others by signing again alone. Changing it needs every signer to sign again. A signed transaction that fails on chain does not move the nonce (the whole transaction rolls back), so without an expiry its signed bytes stay a valid authorization: whoever sees them can submit them again later, with their own fee payer. Set `valid_until` on anything signed in advance (Winternitz and XMSS are the exception: see [Key rotation](#key-rotation)), and move the nonce (see [Unilateral revocation](#unilateral-revocation)) to cancel one that has none.

### Several Signers
One `Advance` takes any number of signers, of any verifiers, with their `Verify`s right before it in the same order:

```
Verify_i  accounts: [vector_i, message]          // the same message in each, signed by each key
Advance   accounts: [vector_1, ..., vector_n, instructions_sysvar]
          data:     [0, valid_until (u64 LE)]
```

Any vector may be followed by one of its [nonce accounts](#nonce-accounts); the message then takes in `SHA256(that account's nonce || the vector's nonce)` for it, and only the nonce account moves.

The message takes in every signer's nonce, so to sign, each signer needs the current nonce of every other. If any one of them moves before the transaction lands, the message is another and every signature is void: everyone signs again. All the signers' nonces move to the same value, the message.

A next key is present only for an account whose key rotates (Winternitz, XMSS).

`Advance` counts its signers (every account that is not a nonce account), takes that many instructions before it as their `Verify`s, checks each against its account, and advances each nonce. An account is listed once (`ListedTwice` otherwise): its one signature is over the whole transaction. Because the message is of the whole transaction, every signer approves everything in it, including what the other accounts do. A `Passthrough` is authorised when an earlier `Advance` lists its account; listing an account is only possible with its signature. The `Passthrough` looks for the transaction's first `Advance` before it, wherever a wallet put it. Only one `Advance` can land in a transaction: each one's message covers the other's `Verify`s, which name the other's message, so neither can be computed first.

A one-time key (Winternitz, XMSS) should sign last: its signature only lands if every other signer's does, and it must not be used for a second message. With co-signers that is a real exposure: if another signer's nonce moves after the one-time signature is released, the transaction is void and the key or leaf is spent on it (see [Key rotation](#key-rotation)). Co-sign with a one-time key only alongside signers whose nonces will not move first.

## Instruction Set
Each instruction of the Vector program starts with its discriminator byte.

| Disc | Name        | Top-Level Callable? | Authorisation                                |
|------|-------------|---------------------|----------------------------------------------|
| `0`  | Advance     | **only** top-level (CPI guarded) | each account's verifier, in the `Verify` before it, over the transaction's message |
| `1`  | Passthrough | **only** top-level (CPI guarded) | the first Advance, earlier, lists every signer |
| `2`  | Initialize  | yes | payer funds creation; anyone can, for any verifier and key |
| `3`  | Withdraw    | only via Passthrough reentry | inherited from the authorising Advance       |
| `4`  | Close       | only via Passthrough reentry | inherited from the authorising Advance       |
| `5`  | InitializeNonce | yes | the nonce account signs, as it does its `CreateAccount`; the vector must exist |
| `6`  | CloseNonce  | only via Passthrough reentry | inherited from the authorising Advance; closes a nonce account of the vector |

`Advance` carries one `valid_until` and nothing else — its handler checks the expiry, checks each account's `Verify`, installs the message as the next nonce (and the next key), and rejects any other data. CPIs under the PDA's signer seeds go in a separate top-level `Passthrough` instruction, whose handler refuses to run unless the first `Advance`, earlier in the transaction, lists every account it signs for. `Close`, `CloseNonce` and `Withdraw` are reachable as top-level instructions in name only — their handlers gate on `vector.is_signer()`, which can only be true when the instruction is reached as a CPI from `Passthrough` (which signs as the PDA via `invoke_signed`), and on the account being a vector account of the program: a nonce account, whose own keypair can sign, is not one. The user authorises any combination of close/withdraw/arbitrary CPIs by signing an `Advance` whose message commits to the sibling `Passthrough`'s exact bytes. Winterwallet combines key advancement and CPIs in one instruction; Vector keeps `Advance` and `Passthrough` separate.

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
| `2` | `ForeignNonce` | `Advance`, `CloseNonce`: the nonce account belongs to another vector |
| `3` | `FreshNonce` | `Advance`, `CloseNonce`: the nonce account was created in this slot |
| `4` | `FreshVector` | `Close`: the vector account was created in this slot |
| `5` | `Expired` | `Advance`: the slot is past the transaction's `valid_until` |
| `6` | `ListedTwice` | `Advance`: an account is listed twice |

A verifier program has its own codes, raised by its `Verify`: Winternitz `0` `KeyReused` (the next key is the key that just signed); XMSS `0` `LeafUsed` (the signature's leaf has signed before) and `1` `TreeExhausted` (the last leaf signed, and the key was not replaced).

## Security Model
The signer is authorizing a concrete transaction buffer, not a reusable nonce and not a partially specified intent. Since the signed message is reconstructed from the instruction sysvar onchain, any material change to the transaction changes the message and invalidates the signature.

This sharply limits relayer authority. A relayer cannot swap programs, rewrite accounts, alter amounts, or append alternative logic while preserving validity. Its role is limited to transport and fee payment.

What the signature does not cover, and whom an account trusts, is in [What is signed, and what is not](#what-is-signed-and-what-is-not) and [Trust](#trust).

`Advance` is CPI-guarded (rejects any non-top-level invocation) so a parent program cannot rewrite the sysvar layout the signature was bound to. `Close`, `CloseNonce` and `Withdraw` rely on the runtime's lamport-mutation rules: only the program that owns an account can decrease its balance, so even if an attacker manufactured an `is_signer = true` account, they could not drain a vector PDA they don't own.

## Privacy
Vector never materializes the authorized transaction buffer onchain ahead of execution. Signing is a purely computation over the `(nonces, transaction)` pair. This means the contents of the transaction itself remain private until the moment a relayer pays to submit it.

This sets Vector apart from other onchain signing primitives which typically require onchain transaction buffer accounts — a smart scaling solution, but also an undesirable property for transactions revealing actionable economic data onchain long before it is executed.

## Nonce Progression
Vector advances state by reusing the message that was just verified as the next nonce:

```
next_nonce = message = SHA256(... SHA256(transaction) || current_nonce || next key ...)
```

where `transaction` covers every instruction but the `Verify`s (see [Message Construction](#message-construction)). Every signer of the `Advance` moves to that one value. See [Initialization](#initialization) for the first nonce. Because `current_nonce` is itself an input to the hash, every nonce transition is a deterministic function of both the prior state and the exact transaction being authorized — there is no separate mixing pass.

The signature itself is not used as the state transition input, as ECDSA signatures contain a malleable per-signature ephemeral scalar. Tying the progression to the hash of the current nonce and the current authorized buffer ensures that state advancement is determined by the actual transaction being authorized.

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
| ML-DSA-44   | 21,968 B           | 1,312 B public key + 20,544 B prepared from it  |
| Winternitz  | 153 B              | 41 B current key                                |
| XMSS        | 157 B              | 41 B current key + 4 B next leaf                |

Two verifiers cannot share an address: the seed takes in the verifier, so the same key derives a different address under each. The header's verifier is what `Advance` checks each `Verify` against.

## Initialization
A Vector account is created via the `initialize` instruction. It allocates the `112 + key_len` byte PDA.

```
accounts: [payer, vector, system_program, verifier]
data:     [2, key]
```

It refuses the zero address as a verifier, and a `vector` that is not the address of this verifier and key.
An address that already holds lamports can still be initialized: the payer
funds only the shortfall.

It then asks the verifier what follows the key, by CPI (its `Expand`, see [Writing a verifier](#writing-a-verifier)), and appends each answer, until the verifier returns nothing: the identity is the key and all the verifier added. Six of the seven verifiers add nothing, so their account is complete in this one call.

**An identity longer than one call can store** (ML-DSA-44's) takes the instruction again, with no key or the same one:

```
accounts: [payer, vector, system_program, verifier]
data:     [2]
```

The runtime lets an account grow by 10,240 bytes an instruction, so a call stops asking when the account cannot take another 1,024, and the next goes on from the account's length. Each leaves the account holding the rent of its length then, from that call's payer. The calls can share a transaction or not, and anyone can send any of them: they can only add what the verifier returns. Return data counts only if the account's verifier set it.

`Initialize` is idempotent, like the associated token program's `CreateIdempotent`: a call on a complete account succeeds and leaves it as it is. So a registration can be sent again after a lost confirmation, and it still lands when someone else opened or finished the account first. A call with another verifier than the account was created with is refused (`IncorrectProgramId`), and so is one with another key (`InvalidInstructionData`).

Until the verifier has returned nothing the account has no nonce (the field is zero), so it is not a vector account yet: nothing advances, acts for or closes it. A nonce is always a SHA-256, so no account that is whole has a zero one.

The key is stored as given, and Vector checks nothing about it, for any verifier. A verifier that adds nothing reads it when it first signs: a key it cannot read only strands the account of whoever registers it. Anyone can create the account of any key; only the key's holder can use it.

The initial nonce is set by the call that completes the account, entirely onchain, using the `sol_get_sysvar` syscall to read the most recent slot hash and height from the `SlotHashes` sysvar: `sha256(seed || latest_slot_entry)`. If an account is closed and the same identity is later re-initialized, the nonce differs, as the slot hash changes in every slot. The header records the slot that call landed in, and `Close` refuses the account in that slot (`FreshVector`), so an account is never closed and created again within one slot, and never starts from a nonce it held before.

## Closing and Partial Withdraw
`Close` sends the PDA's lamports to a `close_to` account and hands the PDA back to the System program, empty. `Withdraw` moves a fixed amount of lamports out, from what the account holds above its rent: only `Close` removes the account, and not in the slot it was created. A Winternitz or XMSS account closes too, though created again it starts over at its first key (see [Key rotation](#key-rotation)).

Both instructions take only `[vector_pda, receiver]` as accounts and gate on `vector.is_signer()`. `CloseNonce` takes `[vector_pda, nonce_account, receiver]`, gates the same way, and empties that [nonce account](#nonce-accounts) of the vector instead. They are not directly callable: the user authorises them by embedding the close/withdraw sub-instruction in a `Passthrough` instruction and signing an `Advance` whose message commits to it. The `Verify` checks the offchain signature and Advance advances the nonce; the sibling Passthrough then re-enters this program with the PDA promoted to signer — that re-entry is what trips the gate.

Because the signed message commits to the entire transaction, the recipient and surrounding instructions are bound to the signature: a relayer cannot redirect the lamports or splice in extra top-level instructions without invalidating it.

## Client SDKs

Both SDKs are the same few functions. They build instructions and the message a key signs; they do not judge a transaction: the programs do. A scheme is the address of its verifier program: one of these, or yours. A signer of an advance is an `AdvanceSigner`: its scheme and identity, a nonce account if it signs over one, and a next key if its key rotates. The message takes each with the nonce it signs over. `valid_until` is optional and the last argument everywhere, and none means no expiry.

| | Rust (`solana-vector-sdk`) | TypeScript (`@blueshift-gg/vector`) |
|---|---|---|
| Addresses | `find_vector_pda`, `find_system_pda`, `vector_seed` | `findVectorPda`, `findSystemPda`, `vectorSeed`, `fetchVectorAccount` |
| Initialize | `create_initialize_instruction`; `create_initialize_instructions` when the verifier adds to the key (ML-DSA-44) | `createInitializeInstruction`; `createInitializeInstructions` when the verifier adds to the key |
| Sign an advance | `sign_advance_instructions`, with the caller's signer | `signAdvanceInstructions`, with `signMessage<Scheme>`, for all seven |
| Several signers | `advance_message`, `create_advance_instructions` | `advanceMessage`, `createAdvanceInstructions` |
| Act | `create_passthrough_instruction`, `create_withdraw_subinstruction`, `create_close_subinstruction` | `createPassthroughInstruction`, `createWithdrawSubinstruction`, `createCloseSubinstruction` |
| Nonce accounts | `signed_nonce`, `create_initialize_nonce_instruction`, `create_close_nonce_subinstruction` | `signedNonce`, `createInitializeNonceInstruction`, `createCloseNonceSubinstruction`, `fetchNonceAccount` |
| Send | | `createV1Transaction` |

`advance_message` / `advanceMessage` takes every signer with its nonce and returns the one value there is: what every key signs, what every `Verify` names, and every signer's next nonce. A key signs `"vector:" || message` (`signed`; its SHA-256, `signedHash` in TypeScript, for Winternitz and XMSS). Pass the fee payer when it is also an account of one of the instructions: the runtime then marks it a writable signer there, and the message covers that flag.

### Rust (`solana-vector-sdk`)

The Vector program takes its address, account header, errors and discriminators from this crate, so the two cannot drift. A verifier's address and lengths come from its own: `solana-vector-ed25519-sdk`, `solana-vector-mldsa44-sdk`.

```rust
use ed25519_dalek::Signer;
use solana_vector_ed25519_sdk::ID as ED25519;
use solana_vector_sdk::{
    create_passthrough_instruction, create_withdraw_subinstruction, sign_advance_instructions,
    signed, AdvanceSigner, PassthroughSigner,
};

let withdraw = create_withdraw_subinstruction(&ED25519, &pubkey, &receiver, lamports);
let passthrough =
    create_passthrough_instruction(&[PassthroughSigner::vector(&ED25519, &pubkey)], &[withdraw]);
// The `Verify` and the `Advance`, signed over everything in the transaction.
let mut instructions = sign_advance_instructions(
    AdvanceSigner::new(&ED25519, &pubkey),
    &nonce,
    |message| key.sign(&signed(message)).to_bytes(),
    &[],
    &[passthrough.clone()],
    None,
    None,
);
instructions.push(passthrough);
// Send `instructions` in one transaction, paid by anyone.
```

Signing is the caller's, in the closure `sign_advance_instructions` takes: `signed(&message)` with any signer of the scheme (its SHA-256 for secp256k1, Winternitz and XMSS; its EIP-191 envelope for EIP-191; ML-DSA-44 with an empty context; Falcon-512 zero-padded to 666 bytes).

### TypeScript (`@blueshift-gg/vector`)

```ts
import {
  createPassthroughInstruction, createV1Transaction,
  createWithdrawSubinstruction, signAdvanceInstructions,
} from "@blueshift-gg/vector";
import { ED25519, signMessageEd25519 } from "@blueshift-gg/vector/ed25519";

const withdraw = createWithdrawSubinstruction(ED25519, identity, receiver, lamports);
const passthrough = createPassthroughInstruction([{ scheme: ED25519, identity }], [withdraw]);
// The `Verify` and the `Advance`, signed over everything in the transaction.
const advance = signAdvanceInstructions(
  { scheme: ED25519, identity, nonce },
  (message) => signMessageEd25519(key, message),
  [],
  [passthrough],
  feePayer.publicKey
);
const tx = createV1Transaction({
  feePayer: feePayer.publicKey,
  instructions: [...advance, passthrough],
  recentBlockhash,
});
await tx.sign([feePayer]);
await connection.sendTransaction(tx);
```

It signs for Ed25519, EIP-191, Secp256k1, Falcon-512 and ML-DSA-44 with `@noble`, and takes a caller's persistent signer for Winternitz and XMSS (see [Key rotation](#key-rotation)). Each scheme is its own entrypoint, so a consumer only pulls the crypto it uses: `import { signMessageFalcon512 } from "@blueshift-gg/vector/falcon512"`. `createV1Transaction` uses `DEFAULT_V1_LIMITS` (1,400,000 compute units, 64 MiB of loaded account data) unless `limits` says otherwise. Requires `@solana/web3.js` ^3.2.1 as a peer dependency; runs in Node and browsers.

The signed message doubles as the next on-chain nonce, so a successful advance always replaces `nonce` with the message that authorized it.

## Operational Patterns

Everything below is native protocol behaviour — no extra programs or formats. The building blocks are the message (the transaction, `valid_until` included, with every signer's nonce and next key hashed in), message-as-next-nonce progression, and the fact that each nonce, a vector's own or a nonce account's, has exactly one outstanding value.

### Nonce accounts

A vector account holds one nonce, so the transactions signed over it run one at a time. For more in flight at once, give the vector nonce accounts: each is a nonce of its own, and a chain of its own, while the vector account still signs, holds the funds and is the authority. One key, many nonce accounts.

- **Create.** As with the System program: a System `CreateAccount` of `NONCE_ACCOUNT_LEN` bytes assigned to Vector, then `InitializeNonce`, both signed by the new account's keypair, so no one can initialize it in between. Anyone can pay for one, for any vector: only the vector's key can advance or close it. Its first nonce is `SHA256("nonce" || address || latest slot hash)`, as a vector's takes in the slot hash.
- **Sign over one.** List it right after its vector in the `Advance` (`AdvanceSigner { nonce_account: Some(address), .. }` / `{ nonceAccount }`). The message takes in `SHA256(nonce account's nonce || vector's own nonce)` (`signed_nonce` / `signedNonce`) for that signer in place of its nonce, and is otherwise unchanged; its `Verify` is the same two accounts. The message covers the `Advance`'s account list, so a signature over one nonce account cannot be moved to another, to the vector's own nonce, or from it. Landing it moves that account's nonce only.
- **In any order.** Transactions over different nonce accounts land, fail and retry independently. Over one nonce account they stay ordered, with the same chain and pre-signing as the vector's own nonce, while the vector's own nonce stays put.
- **Cancel everything.** Move the vector's own nonce: its `Verify` and an `Advance`, with nothing else in their transaction. Every signature outstanding over the vector or any of its nonce accounts dies, since each took in that nonce. The nonce accounts themselves do not move; sign over their new `signed_nonce`.
- **Not in its creation slot.** `Advance` and `CloseNonce` refuse a nonce account in the slot it was created in (`FreshNonce`). So an account closed and created again starts from a slot hash it never had, and never holds a nonce it held before.
- **Close.** `CloseNonce` inside a `Passthrough`, on the vector, the nonce account and a receiver, sends the nonce account's lamports to the receiver and removes it. `create_close_nonce_subinstruction` / `createCloseNonceSubinstruction` build it.
- **One at a time for Winternitz and XMSS.** A next key signed over a nonce account lands like any other. But two nonces in flight would be two signatures by one key, which the program cannot see: sign with such a key over one nonce only, and wait for it to land (see [Key rotation](#key-rotation)).

### Unilateral revocation

An `advance` with empty pre/post instructions is an inert transition: it checks its `Verify`, installs the next nonce, and does nothing else. Signed at the outstanding nonce, it is a kill-switch — landing it orphans every signature derived from that nonce (see [Invalidation and Forward Exposure](#invalidation-and-forward-exposure)). Pre-sign the inert advance in the same session as the transactions it guards; broadcasting it later requires no further access to the key.

A revocation is `sign_advance_instructions` / `signAdvanceInstructions` with empty pre and post instructions, and it verifies as any advance does. The message covers the whole transaction, so it must be broadcast as a transaction of **only** the `Verify` and the advance: one more instruction invalidates the signature.

### Ordered pre-signing

The message computed at sign time **is** the nonce after that advance lands, so a chain of dependent transactions can be pre-signed in one session: sign transaction 1 against the current nonce, transaction 2 against transaction 1's message, and so on. The chain can only execute in order — transaction 2 cannot become valid until transaction 1 has landed — and an inert advance signed at any link's nonce severs the chain from that point.

## Build

Build each program with `cargo build-sbf --arch v0 --manifest-path programs/<name>/Cargo.toml`: `vector`, and the verifiers `ed25519`, `secp256k1`, `eip191`, `falcon512`, `mldsa44`, `winternitz` and `xmss`. The Vector program is 38,864 bytes. The `--arch v0` matters from `cargo-build-sbf` 4.4 on, which builds SBPF v3 by default: dependencies call `sol_sha256`, `sol_keccak256`, `sol_curve_multiscalar_mul` and `sol_secp256k1_recover` as dynamic syscalls, which a v3 build does not link. None is deployed.

## License
MIT
