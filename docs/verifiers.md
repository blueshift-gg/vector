# Writing a verifier

A verifier is a program that answers one question: did the key in this account sign this message? Vector keeps no list of verifiers. `Initialize` takes any address but zero, and yours gets the same treatment as those in the [Readme](../Readme.md#verifiers).

## The program

It is a program ID and one function:

```rust
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_vector_verifier::{signed, Entry};

pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    solana_vector_verifier::verify(accounts, data, verify)
}

pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // This key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    // Yours: does `entry.signature` verify under `identity`?
    if my_scheme::verify(identity, &signed(entry.message), entry.signature) {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}
```

`identity` is what the account stores: the key. `signed` puts the prefix `vector:` before the 32-byte message, so that a signature made for another purpose is never an authorization. A scheme that signs exactly 32 bytes signs its SHA-256.

[vector-ed25519](https://github.com/blueshift-gg/vector-ed25519) is a complete one to copy: the program, an SDK crate that holds its address and lengths, and its tests.

## The rules

- **Check the length of everything.** `Initialize` stores any key as given, so the verifier is what refuses a malformed one. Refusing only strands the account of whoever registered it.
- **Refuse a next key, unless keys rotate.** If they do, decide which next keys are allowed. Vector stores the one you accept, and it must be as long as the identity.
- **Write nothing and trust no extra account.** A `Verify` may be given accounts after the first two. Vector ignores them and no signature covers them, so validate each as input from a stranger.
- **Fit in one transaction.** Next key and signature share about 4 KB with everything else in it, and the check shares its 1,400,000 compute units.

Your verifier can't tell whether the message is about this transaction, and doesn't need to: the `Advance` right after it checks. A `Verify` alone authorizes nothing.

## Test it

[`crates/testing`](../crates/testing/) runs Vector and your program together in [Mollusk](https://github.com/anza-xyz/mollusk). Describe a key, and it takes it through creating the account, advancing, withdrawing, closing, and signing for another program:

```rust
fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&my_verifier::ID, "../target/deploy/my_verifier");
    load_vector(&mut mollusk);
    mollusk
}

#[test]
fn advance() {
    Key {
        name: "my scheme",
        verifier: &my_verifier::ID,
        identity: &public_key,
        identity_len: public_key.len(),
        sign: &|message| secret_key.sign(&signed(message)).to_vec(),
        mollusk,
    }
    .advance_empty();
}
```

Then test what only you can know: malformed keys, signatures of every wrong length, edge values of your scheme, and another key's signature.

## Give it an SDK

One small crate beside the program, which holds its address. The program takes its ID from there, and a client gets a signer that works with everything in Vector:

```rust
pub fn signer<'a>(
    public_key: &[u8; PUBLIC_KEY_LEN],
    mut sign: impl FnMut(&[u8]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(ID, public_key, move |message| Ok(sign(&signed(message))?.to_vec()))
}
```

Hand the caller the exact bytes their key signs, with the prefix and any hash already applied. Take a function and not a private key, so that a wallet or a device can sign. For a key that rotates, set `next_key`; for a verifier that adds to the key, `identity_len`.

In TypeScript a `VectorSigner` is an object with the same fields.

## Keys that need preparing

Some keys cost too much to expand on every signature: ML-DSA-44's takes a million compute units. A verifier can have the account store more than the key, once, as it is created.

`Initialize` calls the verifier with the vector account alone and no data. This is `Expand`. Vector appends the return data, at most 1,024 bytes, and asks again until the verifier returns nothing. The account's length tells the verifier how far along it is. `solana_vector_verifier::verify` answers for a verifier that adds nothing.

An account grows by at most 10,240 bytes per instruction, so a long identity takes several `Initialize`s. `create_initialize_instructions` builds them from the final length.

> [!IMPORTANT]
> Check the key with `created_with` before computing from it. The first `Initialize` stores whatever it carries, so an account could hold the key and then bytes of its creator's choosing, which would read as an expansion under way.

[vector-mldsa44](https://github.com/blueshift-gg/vector-mldsa44) is the example.
