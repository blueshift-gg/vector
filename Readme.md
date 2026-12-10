# Vector
Vector is a Solana primitive for offchain transaction signing: it lets an account be controlled by a key that Solana does not verify natively, and it expires and replays-protects what that key signs without durable nonces.

It works by computing a SHA-256 digest of a transaction offchain, signing `vector:` followed by that digest with one of several supported schemes, and then reproducing the same digest onchain from the instructions sysvar at execution time. The on-chain program verifies the signature before allowing execution to proceed.

This means a Vector account can be controlled by a standard Solana Ed25519 keypair, a plain secp256k1 ECDSA key, an Ethereum (EIP-191) secp256k1 address, or a post-quantum ML-DSA-44, Falcon-512, Winternitz or XMSS key. One program holds every account and all of them share the account header and authorization flow; a scheme the program does not verify itself (Falcon-512) is checked by its own small verifier program, through the [adapter](#the-adapter). Winternitz and XMSS additionally support key rotation and require persistent signing state.

## Execution Model
A Vector authorization flow proceeds as follows:

1. A transaction is constructed offchain.
2. Its instruction buffer, with the signatures left out, is SHA-256 hashed into a message.
3. The message is hashed again with the current Vector nonce, the account address and the signature's expiry slot, and `"vector:" || digest` is signed offchain.
4. The transaction is submitted onchain.
5. Vector reads the instruction sysvar, checks the signature has not expired, recomputes the same digest, and verifies the signature against `"vector:" || digest`.

If verification succeeds, Vector installs that same digest as its next nonce, creating a history-based hashchain. Any CPIs the signer authorized run in a sibling top-level `Passthrough` instruction in the same transaction (see [Passthrough CPI](#passthrough-cpi)); the digest commits to its exact bytes.

Pre-hashing with SHA-256 keeps the input handed to the on-chain verifier constant-sized regardless of how large the hosting transaction is, which dramatically reduces the work performed inside signature verification.

The fee payer or relayer is therefore not entrusted with authority over transaction contents at any time, as they are unable to alter the authorized transaction buffer without invalidating its corresponding signature.

## Transactions

Vector transactions are [V1 transactions](https://solana.com/upgrades/larger-transaction-sizes) (SIMD-0385, live on mainnet since epoch 1035), and both the SDK and the tests build them by default. A V1 transaction may be 4,096 bytes, which ML-DSA-44's key and signature, an XMSS `Advance` (1,078 bytes of signature and next key) and an `Advance` with several signers need; a legacy transaction stops at 1,232. The program reads only the instructions sysvar, so it accepts any format: a legacy transaction works where it fits, with its limits set by Compute Budget instructions that the message then covers.

A V1 transaction carries its limits in the message: compute units, loaded account data, heap and priority fee. They are not instructions, so they are not in the instructions sysvar and no Vector signer signs them: whoever submits the transaction can set them without new signatures. A V1 transaction gets nothing for a limit it leaves out, not even enough loaded data to load the program. `createV1Transaction` sets the most a transaction may request (1,400,000 compute units, 64 MiB of account data) unless told otherwise; tighter limits help a leader schedule it. V1 transactions take no address lookup tables. Local tests need Agave 4.2.2 or later (`solana-test-validator` included).

## Multi-Scheme Support

Vector is one program, `vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV`, for every signing scheme. It verifies Ed25519 and ML-DSA-44 itself; every other scheme is a verifier program behind [the adapter](#the-adapter). It lives in [`programs/vector`](programs/vector/): one file per instruction in [`src/instructions`](programs/vector/src/instructions/), and one file per scheme in [`src/schemes`](programs/vector/src/schemes/). A scheme is one `SigningScheme` impl: its scheme byte, what it stores as the signer's identity, the types of its key, signature and next key, and how it verifies. Every length is the size of one of those types. The instructions are the same for every scheme and reach a scheme only through the `Scheme` table built from that trait. Adding a scheme is deploying a verifier program: the Vector program does not change.

| Scheme | Scheme byte | Identity | Signature | On-Chain Identity Storage | Pre-Sign Wrapper |
|--------|------------|----------|-----------|---------------------------|------------------|
| Ed25519    | `1` | 32-byte public key                | 64 bytes `(r, s)`    | 32 B pubkey                          | `vector:` prefix |
| ML-DSA-44 | `5` | 1,312-byte public key | 2,420 bytes | 1,312 B pubkey + 20,544 B prepared key | `vector:` prefix |
| Adapter | `8` | `verifier[32] \|\| lengths[4] \|\| key` | `digest[32]` + the verifier's | as given | the verifier's |

Each adapter scheme is a program in [`programs`](programs/), and `key` and the signature are its own:

| Verifier | Program | `key` | Signature | Next key | Pre-Sign Wrapper |
|----------|---------|-------|-----------|----------|------------------|
| Secp256k1 | [`programs/secp256k1`](programs/secp256k1/) | 33-byte compressed pubkey | 64 bytes `(r, s)` | none | `vector:` prefix, SHA-256 |
| EIP-191 | [`programs/eip191`](programs/eip191/) | 20-byte ETH address | 65 bytes `(r, s, v)` | none | `vector:` prefix, EIP-191 |
| Falcon-512 | [`programs/falcon512`](programs/falcon512/) | 1,024-byte prepared pubkey | 666 bytes, zero-padded compressed | none | `vector:` prefix |
| Winternitz | [`programs/winternitz`](programs/winternitz/) | 41-byte current key | 849 bytes | the next 41-byte key | `vector:` prefix, SHA-256 |
| XMSS | [`programs/xmss`](programs/xmss/) | 41-byte current key + 4 B next leaf | 1,037 bytes | the next key and leaf, 45 bytes | `vector:` prefix, SHA-256 |

The verifiers' program IDs in this repository are placeholders until they are deployed.

The scheme byte is a field of the account header and a PDA seed. The program reads it from the account and routes to that scheme, so an account is always handled by the scheme that created it. Only `Initialize`, which has no account yet, takes the byte in its instruction data. Zero is not a scheme, so a zeroed account that someone assigns to the program belongs to none.

### Ed25519
The signer's 32-byte Ed25519 public key is stored directly in the account. `Initialize` refuses a key of small order (the eight torsion points) and a second encoding of a point (y at least p): the first can never sign and the second lets anyone sign. The 64-byte `(r, s)` signature is verified directly over the 39 bytes `"vector:" || digest`. Verification uses [`brine-ed25519`](https://github.com/zfedoran/brine-ed25519) with its `fast-sha512` feature, which keeps Ed25519 advance under ~14k CUs.

### Secp256k1 (plain ECDSA)
A standard secp256k1 ECDSA signer with sec1-compressed public keys. A verifier program, [`programs/secp256k1`](programs/secp256k1/). The key is the 33-byte compressed pubkey (`0x02`/`0x03` prefix + 32-byte x-coordinate). Signatures are 64 bytes `(r, s)` with no recovery byte; verification runs standard ECDSA via the [`solana-secp256k1-ecdsa`](https://crates.io/crates/solana-secp256k1-ecdsa) crate (~73k CUs for `Verify` and `Advance`). `Initialize` stores the key as given; one that is not a compressed point of the curve never verifies.

This scheme is the natural fit for non-EIP-191 secp256k1 contexts (Bitcoin-style apps, generic crypto libraries) and pairs with anything producing standard ECDSA signatures.

### EIP-191 (Ethereum)
A verifier program, [`programs/eip191`](programs/eip191/). The key is the signer's 20-byte Ethereum address.

Signatures are 65 bytes: `r(32) || s(32) || v(1)`, where `v` is the ECDSA recovery ID: 0 or 1, or 27 or 28 as wallets return it (the program takes `v % 27`). Embedding `v` in the instruction data allows on-chain verification with a single `sol_secp256k1_recover` call. The recovery ID is part of the signature, so it is outside the signed message and does not create a circular dependency.

Before signing and recovery, the 39 bytes `"vector:" || digest` are wrapped in an EIP-191 personal-sign envelope:

```
signed_hash = keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || digest)
```

This means any standard Ethereum wallet that supports `personal_sign` can produce valid Vector signatures. On-chain, the verifier applies the same EIP-191 wrapping before calling `secp256k1_recover`, then derives the Ethereum address via `keccak256(recovered_pubkey)[12..32]` and compares it against the stored address.

### The adapter
The program verifies Ed25519 and ML-DSA-44 itself. Every other scheme is a **verifier program** of its own, and one scheme byte, `8`, serves all of them: an adapter account stores `verifier[32] || next_key_len (u16 LE) || signature_len (u16 LE) || key`, exactly as `Initialize` was given it. That whole string is the identity, so the address commits to the verifier and the lengths, and the account is still a PDA of Vector with the same header, nonce, `Passthrough`, `Withdraw` and `Close` as any other. Adding a scheme is deploying a verifier; the Vector program does not change.

Everything stays top level, with no CPI. The signer's part of the `Advance` is `next_key || digest[32] || signature`, and the verifier's one instruction, `Verify`, goes right before the `Advance`:

```
Verify   accounts: [vector, instructions_sysvar]
         data:     state (u16 LE) || instruction (u16 LE) || entry (u16 LE)
Advance  ...
```

`Verify` refuses an account that stores other lengths than its verifier's. It reads the key at `state` in the account, and the entry at `entry` in the data of the transaction's instruction `instruction`, and fails unless the signature there is the key's over `"vector:" || digest`. It writes nothing and needs no signer. `Advance` checks the rest: that the instruction before it is the `Verify` of the program the account names, on this account and the instructions sysvar, pointed at this signer's entry, and that the digest in the entry is the one this transaction makes. With several adapter signers the `Verify`s sit together before the `Advance`, the first signer's nearest. The digest covers the `Verify`s as it covers every other instruction, and the transaction lands only if both programs accept. `create_verify_instructions` / `createVerifyInstructions` builds them, and the digest helpers count them in on their own: a client only places them before the `Advance`.

[`crates/verifier`](crates/verifier/) is the contract the two programs share (the layouts above) and the `Verify` handler every verifier runs: a new verifier program is its ID, its lengths and one `verify(identity, entry)` function. [`crates/adapter`](crates/adapter/) (`vector-adapter`) is the client side: one module per verifier, with its `Scheme`, its identity and its `initialize` builder. `vector-core` knows no verifier.

### Falcon-512
Vector supports the post-quantum [Falcon-512](https://falcon-sign.info/) lattice signature scheme through the verifier program in [`programs/falcon512`](programs/falcon512/), built on [`solana-falcon512`](https://github.com/blueshift-gg/solana-falcon512). Falcon is not a NIST standard yet (FN-DSA is a draft), which is why it is outside the Vector program.

**Reference.** The specification is [Falcon / FN-DSA](https://falcon-sign.info) (round 3, Falcon-512). `solana-falcon512` is a verify-only port; the reference implementation it is checked against is [PQClean](https://github.com/PQClean/PQClean)'s `falcon-512` (through `pqcrypto-falcon`, which signs in this repository's tests). Keys and signatures are made by a reference signer, never by Vector. The crate does not check that a public key came from real key generation, only that it parses, so a key nobody holds the secret to can be registered; that only strands the account of whoever registers it.

The key is the 897-byte wire pubkey. To keep verification cheap the account stores its *prepared* form (1024 bytes, with the forward NTT done), which the client computes and `Initialize` stores as given: `falcon512_identity` / `falcon512Identity` build it from the wire key. Nothing vouches for it at `Initialize`; `Verify` refuses a stored key with a coefficient out of range, every time, so a wrong one only strands the account of whoever registered it. `Verify` takes about 175K CU (it varies a little with the key and signature) and the `Advance` after it about 1.5K: set the transaction's compute limit to cover them and any other signers.

Falcon signatures are variable-length (compressed Huffman); the wire format zero-pads to 666 bytes so the signature length is constant.

### ML-DSA-44

Vector verifies [ML-DSA-44 (FIPS 204)](https://csrc.nist.gov/pubs/fips/204/final) through [`solana-ml-dsa`](https://github.com/blueshift-gg/solana-ml-dsa), using SHAKE128/256 and an empty context. The 1,312-byte public key is the identity and is hashed for the PDA seed. Rust callers supply signatures from an external signer; the TypeScript SDK uses Noble's `ml_dsa44`.

The program prepares the key on chain once, following Falcon's approach. The 21,932-byte account holds the 76-byte header, then `public_key[1312] || prepared_key[20544]`. Registration is three `Initialize` calls: the first creates the account and carries the key, the next two are permissionless and grow it; each allocation grows by at most 10,240 bytes. Account length records progress, and `Advance` rejects incomplete accounts. The public key remains fixed.

Registration takes about 1.1M CU and a subsequent `Advance` about 262K CU in local SBPF tests. Figures are approximate: the message hash grows with the transaction, so every `Advance` costs a little more or less than these. Registration and the 2,420-byte signature need a [V1 transaction](#transactions), as every Vector transaction is by default. Registration takes a compute limit of 1,400,000, the default.

### Winternitz and XMSS

Two verifier programs, [`programs/winternitz`](programs/winternitz/) and [`programs/xmss`](programs/xmss/). Winternitz uses [`solana-winternitz`](https://github.com/blueshift-gg/solana-winternitz) (DKKW25 target-sum Winternitz with Keccak-256), and XMSS uses [`solana-xmss`](https://github.com/blueshift-gg/solana-xmss), a generalized XMSS tree of those one-time keys. The one-time instance has an 849-byte signature; the height-8 XMSS instance has a 1,037-byte signature and 256 leaves. Both public keys are 41 bytes. This XMSS variant is not compatible with RFC 8391.

**Transaction size.** An XMSS `Advance` is over the 1,232-byte legacy limit on its own (its signature and next key are 1,078 bytes): it only fits a [V1 transaction](#transactions), the default.

The account is 107 bytes:

```text
nonce[32] || seed[32] || scheme[1] || bump[1] || current_public_key[41]
```

`seed = sha256(first_public_key)` is permanent: it is in the header and in the address. Verification uses `current_public_key`, which can change without moving the account or its assets and authorities. This separation also appears in [Winterwallet's account layout](https://github.com/blueshift-gg/winterwallet/blob/672fc6789b1532ee680f24842d235e0be8737b61/program/src/state.rs).

Both SDKs expose `WINTERNITZ` / `XMSS` and initialization helpers. The identity is `winternitz_identity` / `xmss_identity` of the first public key: keep using it for every instruction and digest after rotation. Signing belongs to a persistent signer that records each leaf as used before it signs, such as the `SigningKey` of `@blueshift-gg/solana-winternitz/signer` or `@blueshift-gg/solana-xmss/signer` (Bun). The TypeScript SDK takes one: `signAdvanceInstructionWinternitz(signer, identity, nonce, nextKey, pre, post, feePayer?)` and `signAdvanceInstructionXmss(...)`, or `signDigestWinternitz` / `signDigestXmss` for an advance with several signers. Sync an XMSS signer with the account's counter first (`signer.requireNextLeafAtLeast(nextLeaf)`). An XMSS advance that keeps its key names the leaf after the one that signs it: `xmss_next_key(key, signer.next_leaf() + 1)` / `xmssNextKey`.

### Key rotation

An `Advance` for a Winternitz or XMSS account carries what the account holds next, before the signature, so the signature covers it: the next Winternitz key, or the XMSS key and the lowest leaf that may sign next. Generate and persist a fresh signer, then authorize its public key with the current signer:

```text
Advance(next_public_key, current-key signature)
Passthrough([...actions])   // optional
```

`create_rotating_advance_instruction` / `createRotatingAdvanceInstruction` builds it, with `rotating_advance_vector_digest` / `rotatingAdvanceVectorDigest` for the digest. Rotation changes only the stored public key; the PDA seed and bump remain fixed. Rotation stays within the account's signing scheme.

The verifier makes a signature that lands use its key up:

- **Winternitz.** `Advance` replaces the key, and `Verify` refuses the same key as the next one (`KeyReused`). A Winternitz account that only co-signs needs nothing but its `Advance`.
- **XMSS.** The account stores the lowest leaf that may sign next. `Verify` refuses a lower leaf (`LeafUsed`); a signer may skip leaves. The next key is the same key with the leaf after the one that signed, or another key at leaf 0, and nothing else. After the last leaf, the key must change (`TreeExhausted`).
- **Listed twice.** An account whose key changes is listed once in an `Advance`. Every `Verify` runs before it, so two entries would both be checked against the one key; `Verify` refuses the account listed twice.

What the program cannot see is signing off chain. Never sign different authorizations with the same Winternitz key or XMSS leaf: once one of them lands the key or leaf is dead, but until then two signatures are public. The program does not check that a replacement key is fresh, so callers still manage key freshness and persistent signing state. Failed salt sampling and abandoned authorizations consume signing attempts too.

**A broadcast signature burns its key or leaf.** A signature is public the moment it leaves the signer, whether or not it lands. If the transaction then fails, expires (`valid_until`), or is dropped, the account still holds the same key, and signing a *different* digest with that Winternitz key or XMSS leaf hands an attacker two signatures under one leaf. With this scheme's target-sum encoding that makes a forgery feasible by grinding salts: for two random signatures under one leaf, a forgery takes about 2^45 Keccak-256 hashes (2^35 to 2^57 depending on the pair), within reach of a GPU farm, and each further signature makes it cheaper. So:

- After a signature is released, only rebroadcast those exact bytes. Never re-sign the same key or leaf for a changed or refreshed transaction.
- Persist the next key (Winternitz) or leaf counter (XMSS) *before* releasing a signature, not after it lands.
- Prefer `NEVER_EXPIRES` (or a generous `valid_until`) for these two schemes: an expiry that lapses before the signature lands strands the account, because the only fix is to re-sign. This is the opposite of the advice for Ed25519 and the others, and it has a cost: a transaction nobody lands can be held and submitted later, so use the longest window you can accept and revoke (move the nonce) if you give up on it.
- Neither program checks that `next_key` is fresh or, for Winternitz, well formed. Rotating back to an earlier key (A→B→A) is accepted, and for XMSS it reopens every leaf that key already used; a malformed `next_key` locks the account. Only the signer can choose `next_key`, because the digest covers it, but the signer's software must never reuse a retired key.
- XMSS leaf 255 can only be used as a rotation, never to keep the key.
- **Closing gives up the address.** `Close` and a `Withdraw` of every lamport work as for any account. The address comes from the first key, and anyone can create the account again: it then starts over at that key (and, for XMSS, at leaf 0) with a fresh nonce, so no advance signed before verifies. A Winternitz first key has already signed once, so the recreated account can never safely sign again. An XMSS key can keep signing from the leaves its signer has not used. Only a signer that kept its record of used keys and leaves may sign for a recreated account: signing from a lost or restored record would reuse a key or leaf.

Rotation and actions are atomic. If any instruction fails, the nonce and key changes roll back. Retain the signed authorization and rebroadcast it unchanged when the cause is resolved. A permanently failing action cannot be repaired by changing the transaction and reusing a Winternitz key; this integration has no separate recovery authorization. The Vector nonce prevents replay of successful transactions, but cannot prevent off-chain leaf reuse.

Build the program with `cargo build-sbf --arch v0 --manifest-path programs/vector/Cargo.toml`. Each verifier builds the same way, from `programs/<verifier>/Cargo.toml`. The `--arch v0` matters from `cargo-build-sbf` 4.4 on, which builds SBPF v3 by default: dependencies call `sol_sha256`, `sol_keccak256`, `sol_curve_multiscalar_mul` and `sol_secp256k1_recover` as dynamic syscalls, which a v3 build does not link. It is undeployed.

### Digest Construction
Every signer of an `Advance` approves the same message: the instructions sysvar buffer with the `Advance`'s next keys and signatures cut out. The `Advance`'s discriminator and its one `valid_until` (a u64 LE slot, `u64::MAX` for none) stay in, so every signature covers the same expiry. Each signer's digest then adds its own nonce, address and next key, so the signatures are the only bytes nobody signs:

```
message = SHA256(buffer[..advance_data_start + 1 + 8] || buffer[advance_data_end..])
digest  = SHA256(message || nonce || vector_address || next_key)
signed  = "vector:" || digest
```

Each signer signs its own `signed`: the shared message, then its account's current nonce, address and next key (empty for a key that never changes), behind the prefix `vector:`.

**Why the prefix.** A key never signs a bare 32-byte hash. Without the prefix, anything that gets a wallet to sign 32 bytes (a login challenge, a hex nonce, another protocol's hash) would be a valid authorization over a digest the attacker chose, and a hardware wallet's "sign message" would show opaque hex. With it, a signature made for another purpose is not an `Advance` authorization, and a wallet shows `vector:` first. Ed25519 signs the 39 bytes directly; plain secp256k1 signs their SHA-256; EIP-191 is `personal_sign` of the 39 bytes; ML-DSA-44 and Falcon-512 sign the 39 bytes as their message; Winternitz and XMSS, which sign a fixed 32 bytes, sign their SHA-256.

**Expiry.** One `valid_until` leads the `Advance`'s data, for every signer. `Advance` fails with `Expired` once the slot is past it. The message covers it, so every signature does: a relayer cannot extend it, and no signer can extend it for the others by signing again alone. Changing it needs every signer to sign again. A signed transaction that fails on chain does not move the nonce (the whole transaction rolls back), so without an expiry its signed bytes stay a valid authorization: whoever sees them can submit them again later, with their own fee payer. Set `valid_until` on anything signed in advance (Winternitz and XMSS are the exception: see [Key rotation](#key-rotation)), and move the nonce (see [Unilateral revocation](#unilateral-revocation)) to cancel one that has none.

Everything else in the buffer — the discriminator, the accounts, CPI payload, surrounding instructions, and sysvar framing — is committed to by the message.

### Several Signers
One `Advance` takes any number of signers, of any schemes:

```
accounts: [vector_1, ..., vector_n, instructions_sysvar]
data:     [0, next_key_1 || sig_1 || ... || next_key_n || sig_n]
```

Any vector may be followed by one of its [nonce accounts](#nonce-accounts); its signature is then over `SHA256(that account's nonce || the vector's nonce)`, and only the nonce account moves.

A next key is present only for an account whose key rotates (Winternitz, XMSS).

The program verifies one signature per account, taking each signature's length from its account's scheme, and advances each nonce. Because each signature is over the whole transaction, every signer approves everything in it, including what the other accounts do. A `Passthrough` is authorised when an earlier `Advance` lists its account; listing an account is only possible with its signature. The `Passthrough` looks for the transaction's first `Advance` before it, wherever a wallet put it. Only one `Advance` can land in a transaction: each one's message covers the other's signatures, so neither can be signed first.

A one-time key (Winternitz, XMSS) should sign last: its signature only lands if every other signer's does, and it must not be used for a second message.

## Instruction Set
Each instruction starts with its discriminator byte.

| Disc | Name        | Top-Level Callable? | Authorisation                                |
|------|-------------|---------------------|----------------------------------------------|
| `0`  | Advance     | **only** top-level (CPI guarded) | offchain signature over the canonical digest |
| `1`  | Passthrough | **only** top-level (CPI guarded) | the first Advance, earlier, lists every signer |
| `2`  | Initialize  | yes | payer funds creation; later calls grow an account too big for one (ML-DSA-44) |
| `3`  | Withdraw    | only via Passthrough reentry | inherited from the authorising Advance       |
| `4`  | Close       | only via Passthrough reentry | inherited from the authorising Advance; with a third account, closes that nonce account of the vector |
| `5`  | InitializeNonce | yes | the nonce account signs, as it does its `CreateAccount`; the vector must exist and not rotate its key |

`Advance` carries one `valid_until`, then for each account its next key (rotating schemes only) and its signature — its handler checks the expiry, verifies each signature, installs the digest as the next nonce (and the next key), and rejects any trailing payload. CPIs under the PDA's signer seeds go in a separate top-level `Passthrough` instruction, whose handler refuses to run unless the first `Advance`, earlier in the transaction, lists every account it signs for. `Close` and `Withdraw` are reachable as top-level instructions in name only — their handlers gate on `vector.is_signer()`, which can only be true when the instruction is reached as a CPI from `Passthrough` (which signs as the PDA via `invoke_signed`), and on the account being a complete vector account of the program: a nonce account, whose own keypair can sign, is not one. The user authorises any combination of close/withdraw/arbitrary CPIs by signing an `Advance` whose digest commits to the sibling `Passthrough`'s exact bytes. Winterwallet combines key advancement and CPIs in one instruction; Vector keeps `Advance` and `Passthrough` separate.

## Passthrough CPI
Vector acts as a narrow CPI gate in front of ordinary Solana execution. Its role is limited to verifying that the current transaction exactly matches the transaction that was signed offchain against the current Vector state. Once `Advance`'s check succeeds, a sibling top-level `Passthrough` instruction in the same transaction replays its embedded sub-instructions, taking its trailing accounts along with the embedded instruction data and performing CPI actions for the owner. The passthrough handler authorises itself by reading, from the instructions sysvar, the first `Advance` before it and checking it lists every signer — transaction atomicity guarantees that advance verified, or the whole transaction aborted.

After Passthrough CPI, the downstream instruction flow proceeds as normal. As Vector does not alter downstream semantics, it composes naturally with all existing Solana instruction patterns, including those that depend on temporary authority transfer or intra-transaction liquidity, such as flash loans.

Although `passthrough` only replays its own embedded sub-instructions, the digest `advance` verifies covers every top-level instruction in the hosting transaction — including the passthrough's data and account layout. Pre- and post-instructions placed alongside `advance` are committed to by the same signature even though Vector never executes them itself. This is what lets a compute-budget instruction, balance check, or memo coexist with a Vector-authorized payload without weakening the signer's authority — provided they are part of the buffer at signing time; a relayer cannot add them afterwards without invalidating the signature.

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
| `3` | `KeyRotates` | `InitializeNonce`: the vector's key changes as it signs (Winternitz, XMSS) |
| `4` | `FreshNonce` | `Advance`, `Close`: the nonce account was created in this slot |
| `5` | `FreshVector` | `Close`: the vector account was created in this slot |
| `6` | `Expired` | `Advance`: the slot is past the transaction's `valid_until` |

A verifier program has its own codes, raised by its `Verify`: Winternitz `0` `KeyReused` (the next key is the key that just signed); XMSS `0` `LeafUsed` (the signature's leaf has signed before) and `1` `TreeExhausted` (the last leaf signed, and the key was not replaced).

## Security Model
The signer is authorizing a concrete transaction buffer, not a reusable nonce and not a partially specified intent. Since the signed digest is reconstructed from the instruction sysvar onchain, any material change to the transaction changes the digest and invalidates the signature.

This sharply limits relayer authority. A relayer cannot swap programs, rewrite accounts, alter amounts, or append alternative logic while preserving validity. Its role is limited to transport and fee payment.

`Advance` is CPI-guarded (rejects any non-top-level invocation) so a parent program cannot rewrite the sysvar layout the signature was bound to. `Close` and `Withdraw` rely on the runtime's lamport-mutation rules: only the program that owns an account can decrease its balance, so even if an attacker manufactured an `is_signer = true` account, they could not drain a vector PDA they don't own.

## Privacy
Vector never materializes the authorized transaction buffer onchain ahead of execution. Signing is a purely computation over the `(nonce, address, transaction)` tuple. This means the contents of the transaction itself remain private until the moment a relayer pays to submit it.

This sets Vector apart from other onchain signing primitives which typically require onchain transaction buffer accounts — a smart scaling solution, but also an undesirable property for transactions revealing actionable economic data onchain long before it is executed.

## Nonce Progression
Vector advances state by reusing the same SHA-256 digest that was just verified as the next nonce:

```
next_nonce = SHA256(message || current_nonce || vector_address || next_key)
```

where `message` covers the entire instructions sysvar buffer minus the signatures. See [Initialization](#initialization) for the first nonce. Because `current_nonce` is itself an input to the hash, every nonce transition is a deterministic function of both the prior state and the exact transaction being authorized — there is no separate mixing pass.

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

The first mitigation is built in: every `Advance` carries one `valid_until` slot, which the message covers. `Advance` fails with `Expired` once the slot is past it, so a withheld or failed transaction dies on its own. `u64::MAX` means no expiry; use it only for what a kill-switch can cancel.

For deadlines `valid_until` cannot express, the other is a small timeout instruction placed as a top-level instruction alongside `advance`. Because the signature commits to the entire instructions sysvar, the timeout is part of the authorized buffer. A minimal program such as [sbpf-asm-timeout](https://github.com/deanmlittle/sbpf-asm-timeout) reads a deadline from its instruction data, reads the current slot or unix timestamp from the clock sysvar, and aborts if the deadline has passed. Any submission attempt after the deadline fails, invalidating the signature.

Beyond the slot, Vector stays unopinionated about expiration so users can compose with whatever deadline primitive suits their needs (unix-time-based, oracle-based) without bloating the core protocol.

## Relayers and EOAs
Vector constrains a relayer from modifying a user's transaction. It makes no attempt to eliminate the relayer's own trust and custody risks towards the user. Relayers may fail operationally even though Vector's transaction authorization remains intact.

This means that, while Vector is compatible with all EOAs, including those of relayers, it is up to relayers to protect themselves from all forms of operational risks, such as loss of funds, reassignment, or otherwise somehow becoming bricked.

One simple way to mitigate this is to require Vector users to place an ownership and balance check instruction at the end of their transaction. By knowing the balance of a relayer's EOA at the start of a transaction, it is sufficient to simply check that its balance has since increased or remains the same, and that it still belongs to the SystemProgram. This protects relayers by virtue of their right of refusal to sign.

## Account Layout

A Vector account is a PDA at `["vector", [scheme], seed]`, with a fixed 76-byte header followed by the scheme's identity bytes:

```
nonce:    [u8; 32]  // offset  0 — current state nonce
seed:     [u8; 32]  // offset 32 — sha256 of the key the account was created with
created:  u64       // offset 64 — the slot the account was created in
scheme:   u8        // offset 72 — scheme byte
bump:     u8        // offset 73 — PDA bump seed
system_bump: u8     // offset 74 — bump of the account's system PDA
pad:      u8        // offset 75 — zero
identity: [u8; N]   // offset 76 — N = stored identity length
```

The system PDA is `[vector address, system_bump]` under the program and belongs to the System program. The pad keeps the identity at a multiple of 4, where ML-DSA-44 reads its prepared key in place.

A nonce account is a keypair account, as a System nonce account is: 72 bytes, owned by the program:

```
nonce:   [u8; 32]  // offset  0 — the chain's current link
vector:  [u8; 32]  // offset 32 — the vector account whose key signs over it
created: u64       // offset 64 — the slot it was created in
```

No vector account is 72 bytes, so the program tells the two apart by length: every instruction that acts for a vector loads it with one check, that it is the program's, names a known scheme in its header, and is exactly as long as that scheme says. A nonce account never passes it.

The seed is the SHA-256 of the key given to `Initialize`, for every scheme. It is stored so the account can sign as itself without re-deriving it. For Winternitz/XMSS it is the hash of the first identity, also after rotation.

| Scheme      | Total Account Size | Identity Bytes (offset 76)                      |
|-------------|--------------------|-------------------------------------------------|
| Ed25519     | 108 B              | 32 B public key                                 |
| Adapter     | 112 B + key (EIP-191: 132 B, Secp256k1: 145 B, Winternitz: 153 B, XMSS: 157 B, Falcon-512: 1136 B) | verifier, lengths, key, as given |
| ML-DSA-44   | 21,932 B           | 1,312 B public key + 20,544 B prepared key |

Two schemes cannot share a PDA: the scheme byte is one of the seeds, and an adapter account's identity starts with its verifier and lengths, so the same key derives a different address under each scheme and each verifier. The header's scheme byte is what the program routes on.

## Initialization
A Vector account is created via the `initialize` instruction, which allocates the `76 + stored_identity_len` byte PDA. Instruction data: `[disc, scheme, ...key]` (the only instruction that carries the scheme byte), where `key` is the identity:

| Scheme      | `key`                     | Stored Identity                              |
|-------------|---------------------------|----------------------------------------------|
| Ed25519     | 32-byte pubkey            | the pubkey verbatim                          |
| Adapter     | `verifier[32] \|\| lengths[4] \|\| key` | as given |
| ML-DSA-44   | 1,312-byte public key     | `pk[1312] \|\| prepared[20544]`, over 3 × `initialize` |

`initialize` allocates the full `76 + stored_identity_len` bytes, and every
scheme but ML-DSA-44 registers in one call. An instruction can grow an account
by at most 10,240 bytes, so ML-DSA-44's first `initialize` creates that much
and two more, with no data, grow and fill the rest; the three fit one
transaction.
An address that already holds lamports can still be initialized: the payer
funds only the shortfall.

For Ed25519, the pubkey must be a valid curve point. An adapter account's key is stored as given, and its verifier reads it when it first signs: a key the verifier cannot read only strands the account of whoever registers it. For ML-DSA-44, the public key is stored verbatim and expanded across the three `initialize` calls.

The initial nonce is derived entirely onchain using the `sol_get_sysvar` syscall to read the most recent slot hash and height from the `SlotHashes` sysvar: `sha256(seed || latest_slot_entry)`. If an account is closed and the same identity is later re-initialized, the nonce differs, as the slot hash changes in every slot. The header records the slot the account was created in, and `Close` refuses the account in that slot (`FreshVector`), so an account is never closed and created again within one slot, and never starts from a nonce it held before.

## Closing and Partial Withdraw
`Close` empties the PDA's lamports into a `close_to` account; the runtime removes an account with no lamports at the end of the transaction. `Withdraw` moves a fixed amount of lamports out; the runtime refuses to leave the account below rent-exemption unless it leaves it empty. A Winternitz or XMSS account closes too, though created again it starts over at its first key (see [Key rotation](#key-rotation)).

Both instructions take only `[vector_pda, receiver]` as accounts and gate on `vector.is_signer()`. They are not directly callable: the user authorises them by embedding the close/withdraw sub-instruction in a `Passthrough` instruction and signing an `Advance` whose digest commits to it. Advance verifies the offchain signature and advances the nonce; the sibling Passthrough then re-enters this program with the PDA promoted to signer — that re-entry is what trips the gate.

Because the signed digest commits to the entire transaction, the recipient and surrounding instructions are bound to the signature: a relayer cannot redirect the lamports or splice in extra top-level instructions without invalidating it.

## Client SDKs

### Rust (`vector-core`)

The `vector-core` crate provides off-chain helpers for constructing Vector transactions. It depends on the program crate itself, so the program ID, the account header, the discriminators and every scheme's byte and lengths come from the program and cannot drift. It exposes `PROGRAM_ID` and the program's `Scheme` descriptor (`id`, `identity_len`, `stored_identity_len`, `signature_len`, `next_key_len`) with the constants `ED25519` and `MLDSA44`. The verifiers' constants (`SECP256K1`, `EIP191`, `FALCON512`, `WINTERNITZ`, `XMSS`), identities, `initialize` builders and signers are in `vector-adapter`, one module per verifier:

- `find_vector_pda(&scheme, identity)` — derive the canonical Vector PDA (`["vector", [scheme], sha256(identity)]`).
- `create_initialize_ed25519(payer, pubkey)` / `create_initialize_mldsa44(payer, public_key)`, and in `vector-adapter` `create_initialize_secp256k1_eip191(payer, eth_addr)` / `create_initialize_secp256k1_ecdsa(payer, compressed_pubkey)` / `create_initialize_falcon512` / `create_initialize_winternitz` / `create_initialize_xmss` — convenience wrappers; ML-DSA-44's returns its three instructions.
- `create_initialize_instruction(payer, &scheme, identity)` — generic init-instruction builder; `create_initialize_instructions` returns every call the scheme needs.
- `find_system_pda(&vector)` — the account's system PDA.
- `create_close_subinstruction(&scheme, identity, close_to)` / `create_withdraw_subinstruction(&scheme, identity, receiver, lamports)` — sub-instruction builders for embedding inside a `passthrough` payload.
- `create_advance_instruction(&scheme, identity, signature)` — assemble an advance instruction (signature only, no embedded payload) from a precomputed signature. `create_multi_advance_instruction(valid_until, &[(AdvanceSigner::new(&scheme, identity), signature)])` does the same for several signers; the first argument is the one `valid_until` for all of them (`NEVER_EXPIRES` for none) and `nonce_account` names the nonce account it signs over. The builders check the signature and next-key lengths. For Winternitz and XMSS use `create_rotating_advance_instruction(&scheme, identity, next_key, signature)`.
- `create_passthrough_instruction(&scheme, identity, sub_ixs)` — assemble the passthrough instruction that replays `sub_ixs` under the PDA's signer seeds; include it among the pre/post instructions so the digest commits to it. `create_system_passthrough_instruction` signs as the system PDA; `create_multi_passthrough_instruction(&[PassthroughSigner::vector(&scheme, identity), PassthroughSigner::system(..)], sub_ixs)` signs for several.
- `create_verify_instructions(&[AdvanceSigner], first)` — the `Verify` of each adapter signer, to place right before the advance (the digest helpers already count them in); `adapter_signature(&digest, &signature)` is what such a signer gives the advance as its signature. In `vector-adapter`, `falcon512_identity(wire_pubkey)` is a Falcon-512 account's identity (it prepares the key) and `create_initialize_falcon512(payer, wire_pubkey)` creates it; `adapter_identity`, `adapter_scheme` and `verified_advance` are what a verifier's client module is built from.
- `advance_vector_digest(&scheme, nonce, identity, pre, post, fee_payer)` — recompute the SHA-256 digest the on-chain program will verify. For Winternitz and XMSS use `rotating_advance_vector_digest`. With several signers, compute `advance_message(valid_until, &[AdvanceSigner::new(&scheme, identity)], pre, post, fee_payer)` once, then `signer_digest(&message, nonce, &vector, next_key)` for each. A key signs `signed(&digest)`, which is `"vector:" || digest`; the `sign_advance_instruction_*` helpers do that and sign a signature that never expires.
- `sign_advance_instruction_ed25519(signing_key, nonce, pre, post, fee_payer)` — sign with Ed25519.
- `sign_advance_instruction_secp256k1_eip191(signing_key, nonce, pre, post, fee_payer)` (`vector-adapter`) — sign with EIP-191 (envelope, 65-byte sig).
- `sign_advance_instruction_secp256k1_ecdsa(signing_key, nonce, pre, post, fee_payer)` (`vector-adapter`) — sign with plain secp256k1 ECDSA (64-byte sig).
- `signed_nonce(&nonce, &vector_nonce)` / `create_initialize_nonce_instruction(&nonce_account, &vector)` / `create_close_nonce_subinstruction(&scheme, identity, &nonce_account, &close_to)` / `NonceAccount::LEN` — nonce accounts.
- `verify_advance(valid_until, &[AdvanceEntry], pre, post, fee_payer, slot)` — verify every signer of an advance fully offline with the program's own code, for every scheme: several signers, nonce accounts (`SignerNonce::Account { account, vector }`), expiry (against `slot`) and a rotated Winternitz/XMSS key (`AdvanceEntry::current_key`). Returns each signer's digest (= its next nonce). `verify_advance_signature(AdvanceSigner::new(&scheme, identity), nonce, pre, post, fee_payer, signature)` is the one-signer shorthand. See [Offline verification](#offline-verification).
- `ed25519_pubkey` / `secp256k1_eip191_eth_address` / `secp256k1_compressed_pubkey` / `eth_address_from_pubkey` / `eip191_envelope_hash(digest)` — identity/envelope utilities. `signed(digest)` / `SIGNED_PREFIX` — what a key signs.

Falcon-512 and ML-DSA-44 signing are intentionally left to the caller (`solana-falcon512` and `solana-ml-dsa` are verify-only) — pair with an external signer such as `pqcrypto-falcon` or `fips204` (empty context) and feed the wire-format signature into `create_advance_instruction` (for Falcon-512, `adapter_signature` of the digest and it).

### TypeScript (`@blueshift-gg/vector`)

The TypeScript SDK mirrors the Rust SDK and exposes the same `Scheme` objects (`ED25519`, `EIP191`, `FALCON512`, `MLDSA44`, `SECP256K1`, `WINTERNITZ`, `XMSS`):

- `findVectorPda(scheme, identity)` — derive the canonical Vector PDA.
- `fetchVectorAccount(connection, scheme, identity)` — fetch and deserialize the 76-byte header (`created` is the slot it was created in).
- `createInitializeEd25519(payer, pubkey)` / `createInitializeEip191(payer, ethAddress)` / `createInitializeSecp256k1(payer, compressedPubkey)` / `createInitializeFalcon512(payer, wirePubkey)` / `createInitializeMlDsa44(payer, publicKey)` — convenience wrappers; ML-DSA-44's returns its three instructions.
- `createInitializeInstruction(payer, scheme, identity)` — generic init builder; `createInitializeInstructions` returns every call the scheme needs.
- `findSystemPda(vector)` — the account's system PDA.
- `createCloseSubinstruction(scheme, identity, closeTo)` / `createWithdrawSubinstruction(scheme, identity, receiver, lamports)` — sub-instruction builders.
- `createAdvanceInstruction(scheme, identity, signature)` — assemble from precomputed signature (signature only, no embedded payload). `createMultiAdvanceInstruction([{ scheme, identity, nonceAccount?, nextKey?, signature }])` does the same for several signers. For Winternitz and XMSS use `createRotatingAdvanceInstruction(scheme, identity, nextKey, signature)`.
- `createPassthroughInstruction(scheme, identity, subIxs)` — assemble the passthrough instruction that replays `subIxs` under the PDA's signer seeds; include it among the pre/post instructions so the digest commits to it. `createSystemPassthroughInstruction` signs as the system PDA; `createMultiPassthroughInstruction([{ scheme, identity, system? }], subIxs)` signs for several.
- `createVerifyInstructions([{ scheme, identity }], first)` — the `Verify` of each adapter signer, to place right before the advance (the digest helpers already count them in); `falcon512Identity(wirePubkey)` is a Falcon-512 account's identity (it prepares the key; `falcon512Prepare` and `falcon512WirePubkey` go each way). `adapterIdentity`, `adapterScheme` and `adapterSignature` do the same for any verifier.
- `advanceVectorDigest(scheme, nonce, identity, pre, post, feePayer?)` — recompute the digest. For Winternitz and XMSS use `rotatingAdvanceVectorDigest`. With several signers, `advanceMessage([{ scheme, identity, nextKey? }], pre, post, feePayer?)` once, then `signerDigest(message, nonce, vector, nextKey?)` for each.
- `signAdvanceInstructionEd25519(signingKey, nonce, pre, post, feePayer?)` — sign with Ed25519.
- `signAdvanceInstructionEip191(privateKey, nonce, pre, post, feePayer?)` — sign with EIP-191 secp256k1.
- `signAdvanceInstructionSecp256k1(privateKey, nonce, pre, post, feePayer?)` — sign with plain secp256k1 ECDSA.
- `signAdvanceInstructionFalcon512(keypair, nonce, pre, post, feePayer?)` — sign with Falcon-512 (post-quantum) via [`@noble/post-quantum/falcon.js`](https://github.com/paulmillr/noble-post-quantum); plus `falcon512Keygen`, `falcon512PublicKey`.
- `signAdvanceInstructionMlDsa44(keypair, nonce, pre, post, feePayer?)` — sign with ML-DSA-44 (FIPS 204, post-quantum) via `@noble/post-quantum/ml-dsa.js`, empty context; plus `mldsa44Keygen`, `mldsa44PublicKey`.
- `signDigestEd25519(key, digest)` / `signDigestSecp256k1` / `signDigestEip191` / `signDigestFalcon512` / `signDigestMlDsa44` — sign one signer's `signerDigest`, for an advance with several signers: pass the results to `createMultiAdvanceInstruction`.
- `signedNonce(nonce, vectorNonce)` / `createInitializeNonceInstruction(nonceAccount, vector)` / `createCloseSubinstruction(scheme, identity, closeTo, nonceAccount?)` / `NONCE_ACCOUNT_LEN` / `NonceAccount.fromAccountData(data)` / `fetchNonceAccount(connection, nonceAccount)` — nonce accounts.
- `verifyAdvanceSignature({ scheme, identity, nonceAccount? }, nonce, pre, post, signature, feePayer?)` — verify an advance signature fully offline, for every scheme; for Winternitz and XMSS pass `current: { key, nextLeaf }`, the key and XMSS leaf counter the account holds now (default: the identity, leaf 0), and the program's rules apply (`RejectedError` with `KeyReused`, `LeafUsed` or `TreeExhausted`). Returns the digest (= next nonce) or throws a named error. Plus `normalizeEip191RecoveryByte(v)` for converting Ethereum tooling's legacy 27/28 recovery byte at assembly time.
- `verifyAdvanceTransaction({ transaction, vectors, nonceAccounts?, feePayer?, slot? })` — verify every signer of an assembled transaction (a V1 `VersionedTransaction` or legacy `Transaction`, the bytes of either, or its instructions): finds the `Advance`, parses each signer including a nonce account listed after its vector, recomputes the message and each digest, and returns per-signer `{ ok, error, digest, validUntil, .. }`. Pass `slot` to refuse an expired signature.
- `createV1Transaction({ feePayer, instructions, recentBlockhash, limits? })` — the unsigned V1 transaction to send (`await tx.sign([feePayer])`), with `DEFAULT_V1_LIMITS` (1,400,000 compute units, 64 MiB of loaded account data) unless `limits` says otherwise. `verifyAdvanceTransaction` takes it, or its bytes, as well.
- Every sign, digest and builder function takes an optional trailing `validUntil` (default `NEVER_EXPIRES`); keys sign `signedMessage(digest)`, which is `"vector:" || digest` (`signedDigest` for Winternitz and XMSS). Requires `@solana/web3.js` ^3.2.1 as a peer dependency; the SDK runs in Node and browsers.
- `ed25519Identity(privateKey)` / `eip191EthAddress(privateKey)` / `secp256k1CompressedPubkey(privateKey)` / `eip191EnvelopeHash(digest)` — key/envelope utilities; `eip191Identity(ethAddress)` / `secp256k1Identity(compressedPubkey)` / `winternitzIdentity(publicKey)` / `xmssIdentity(publicKey)` / `falcon512Identity(wirePubkey)` — an adapter account's identity.

The TypeScript SDK implements signing for Ed25519, EIP-191, Secp256k1, Falcon-512 and ML-DSA-44, and takes a caller's persistent signer for Winternitz and XMSS (see [Key rotation](#key-rotation)); it verifies all seven, with [`@blueshift-gg/solana-winternitz`](https://www.npmjs.com/package/@blueshift-gg/solana-winternitz) and [`@blueshift-gg/solana-xmss`](https://www.npmjs.com/package/@blueshift-gg/solana-xmss) for the hash-based two. Falcon-512 uses `@noble/post-quantum`'s compressed detached signature zero-padded to the 666-byte wire format `solana-falcon512` reads. The plain Secp256k1 scheme uses [`@noble/curves/secp256k1`](https://github.com/paulmillr/noble-curves) `secp256k1.sign(...).toCompactRawBytes()` for the 64-byte `(r, s)` wire form.

Each scheme is its own importable entrypoint (the npm feature-flag analogue) so a consumer only pulls the crypto it uses: `import { signAdvanceInstructionFalcon512 } from "@blueshift-gg/vector/falcon512"` (Falcon + PQ lib only), `"@blueshift-gg/vector/mldsa44"` likewise vs `import { ... } from "@blueshift-gg/vector"` (everything).

The signed digest doubles as the next on-chain nonce, so a successful advance always replaces `nonce` with the digest that authorized it.

## Operational Patterns

Everything below is native protocol behaviour — no extra programs or formats. The building blocks are the digest (`SHA256(message || nonce || vector_address || next_key)`, over a message that covers `valid_until`), digest-as-next-nonce progression, and the fact that each nonce, a vector's own or a nonce account's, has exactly one outstanding value.

### Offline verification

Both SDKs ship a verify function that recomputes the digest from the full instruction layout and checks the signature as the on-chain program will — no RPC. The Rust one runs the program's own `initialize` and `advance` for the scheme, with `sol_secp256k1_recover` as the runtime implements it, so it cannot disagree with the chain. The TypeScript one verifies with `@noble`, and shares its digest pins and `fixtures/program.json` with the Rust tests. A PASS means the transaction will verify on-chain against the same nonce; the returned digest is the account's next nonce.

```rust
use vector_core::{verify_advance_signature, AdvanceSigner, ED25519};

let next_nonce = verify_advance_signature(
    AdvanceSigner::new(&ED25519, &pubkey), &nonce, &pre_ixs, &post_ixs, None, signature,
)?;
```

The fee payer affects the digest only when its key appears in a committed instruction: message-level flag promotion then folds it in as a writable signer.

### Nonce accounts

A vector account holds one nonce, so the transactions signed over it run one at a time. For more in flight at once, give the vector nonce accounts: each is a nonce of its own, and a chain of its own, while the vector account still signs, holds the funds and is the authority. One key, many nonce accounts.

- **Create.** As with the System program: a System `CreateAccount` of `NONCE_ACCOUNT_LEN` bytes assigned to Vector, then `InitializeNonce`, both signed by the new account's keypair, so no one can initialize it in between. Anyone can pay for one, for any vector: only the vector's key can advance or close it. Its first nonce is `SHA256("nonce" || address || latest slot hash)`, as a vector's takes in the slot hash. `InitializeNonce` costs 727 CUs.
- **Sign over one.** List it right after its vector in the `Advance` (`AdvanceSigner { nonce_account: Some(address), .. }` / `{ nonceAccount }`). The signer signs over `SHA256(nonce account's nonce || vector's own nonce)` (`signed_nonce` / `signedNonce`) in place of a nonce; the digest is otherwise unchanged. The message covers the account list, so a signature over one nonce account cannot be moved to another. Landing it moves that account's nonce only.
- **In any order.** Transactions over different nonce accounts land, fail and retry independently. Over one nonce account they stay ordered, with the same chain and pre-signing as the vector's own nonce, while the vector's own nonce stays put.
- **Cancel everything.** Move the vector's own nonce: one `Advance` entry, with nothing else in its transaction. Every signature outstanding over the vector or any of its nonce accounts dies, since each took in that nonce. The nonce accounts themselves do not move; sign over their new `signed_nonce`.
- **Not in its creation slot.** `Advance` and `Close` refuse a nonce account in the slot it was created in (`FreshNonce`). So an account closed and created again starts from a slot hash it never had, and never holds a nonce it held before.
- **Close.** `Close` inside a `Passthrough`, with the nonce account as a third account, sends its lamports to the receiver and removes it. `create_close_nonce_subinstruction` / `createCloseSubinstruction` build it.
- **Not for Winternitz or XMSS.** Two nonces in flight would be two signatures by one key, so `InitializeNonce` refuses those vectors (`KeyRotates`).

### Unilateral revocation

An `advance` with empty pre/post instructions is an inert transition: it verifies, installs the next nonce, and does nothing else. Signed at the outstanding nonce, it is a kill-switch — landing it orphans every signature derived from that nonce (see [Invalidation and Forward Exposure](#invalidation-and-forward-exposure)). Pre-sign the inert advance in the same session as the transactions it guards; broadcasting it later requires no further access to the key.

Both SDKs ship this as sugar over the advance signers: `sign_revocation_instruction_ed25519(key, nonce)` / `_secp256k1_ecdsa` / `_secp256k1_eip191` (Rust), `signRevocationInstructionEd25519(key, nonce)` / `Secp256k1` / `Eip191` (TypeScript), plus `revocation_digest(scheme, nonce, identity)` / `revocationDigest(...)` to recompute what they commit to. Verifying one is just the ordinary advance verifier with empty pre/post. The digest commits to the broadcasting transaction's instructions sysvar, so the revocation must be broadcast as a transaction containing **only** the advance instruction — adding so much as a compute-budget ix afterwards invalidates the signature. The three covered schemes fit the default compute budget (~13k/26k/72k CUs); Falcon-512 has no zero-arg sugar by design — sign via the advance signer with a compute-budget pre-instruction committed at sign time, since its ~172k CU inert advance leaves little headroom under the 200k default.

### Ordered pre-signing

The digest returned at sign time **is** the nonce after that advance lands, so a chain of dependent transactions can be pre-signed in one session: sign transaction 1 against the current nonce, transaction 2 against transaction 1's digest, and so on. The chain can only execute in order — transaction 2 cannot become valid until transaction 1 has landed — and an inert advance signed at any link's nonce severs the chain from that point.

### Expiry

Set `valid_until` (one per transaction) on every pre-signed transaction (see [Transaction Expiration](#transaction-expiration)). A timeout instruction placed inside the signed buffer is committed to by the digest like everything else, for a deadline a slot cannot express. Pair pre-signed transactions with one such as [sbpf-asm-timeout](https://github.com/deanmlittle/sbpf-asm-timeout) so a withheld transaction dies on its own instead of waiting for a kill-switch.

## License
MIT
