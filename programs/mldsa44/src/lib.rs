//! The ML-DSA-44 (FIPS 204) verifier for Vector accounts, with SHAKE128/256
//! and an empty context. See [`vector_verifier`].
//!
//! Verifying against the 1,312-byte public key expands it first, at about a
//! million compute units. So the identity is the public key and then the
//! key already expanded, its prepared form: 21,856 bytes.
//!
//! An account is created with the public key, and `Expand` returns the
//! prepared key a polynomial at a time, each computed from the public key
//! in the account, as Vector's `Initialize` appends them.
//!
//! # Expand
//!
//! See [`vector_verifier`]. Returns the next of the prepared key's twenty
//! polynomials, 1,024 bytes each, then the 64-byte hash of the public key,
//! then nothing.
//!
//! # Verify
//!
//! See [`vector_verifier::verify`]. A signature is 2,420 bytes, over
//! `"vector:" || message`.
#![no_std]

use pinocchio::{cpi::set_return_data, error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;
use solana_ml_dsa::ml_dsa_44::{PreparedPoly, PreparedVerifyingKey, Signature, VerifyingKey};
use vector_verifier::{signed, Entry, EXPAND_LEN, IDENTITY};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    pinocchio::program_entrypoint!(super::process_instruction);
    // Nothing allocates: every buffer is on the stack. An allocation panics.
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

// A placeholder until the program has its deployment key.
declare_id!("8pDjwAqThtE93dqcF4oa9ijsnQyiZV7qBcTuqJ6Hh59x");

/// A prepared key, with SHAKE128/256 as FIPS 204 specifies.
type PreparedKey = PreparedVerifyingKey<false>;

/// Length of a public key: what an account is created with.
pub const PUBLIC_KEY_LEN: usize = VerifyingKey::<false>::BYTE_LEN;

/// Length of the identity: the public key, then the prepared key.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN + PreparedKey::BYTE_LEN;

// A polynomial is one `Expand`. The prepared key is read in place, as
// 32-bit coefficients, so it starts at a multiple of 4 in the account.
const _: () = assert!(size_of::<PreparedPoly>() == EXPAND_LEN);
const _: () = assert!((IDENTITY + PUBLIC_KEY_LEN).is_multiple_of(4));

pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match accounts {
        [vector] => expand(vector),
        _ => vector_verifier::verify(accounts, instruction_data, verify),
    }
}

/// `Expand`: return what follows the identity `vector` holds so far.
fn expand(vector: &AccountView) -> ProgramResult {
    let account = vector.try_borrow()?;
    let (public_key, prepared) = account
        .get(IDENTITY..)
        .and_then(|identity| identity.split_at_checked(PUBLIC_KEY_LEN))
        .ok_or(ProgramError::InvalidAccountData)?;
    let public_key = VerifyingKey::<false>::ref_from_bytes(public_key)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    // Vector appends exactly what this returns, so the prepared key so far
    // is whole polynomials, and then the hash.
    if prepared.len() == PreparedKey::BYTE_LEN {
        return Ok(());
    }
    if prepared.len() == PreparedKey::PUBLIC_KEY_HASH_OFFSET {
        set_return_data(&public_key.public_key_hash());
        return Ok(());
    }
    let index = prepared.len() / EXPAND_LEN;
    let mut polynomial: PreparedPoly = [0; EXPAND_LEN / size_of::<u32>()];
    public_key
        .prepare_poly_into(
            index / PreparedKey::ROW,
            index % PreparedKey::ROW,
            &mut polynomial,
        )
        .map_err(|_| ProgramError::InvalidAccountData)?;
    // SAFETY: 256 `u32`s are 1,024 initialized bytes, in the byte order the
    // prepared key is read back in.
    set_return_data(unsafe { &*(&raw const polynomial).cast::<[u8; EXPAND_LEN]>() });
    Ok(())
}

/// Check that the key `identity` signed `entry`'s message.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    // Read in place, as 32-bit coefficients, after the public key.
    let key = identity
        .get(PUBLIC_KEY_LEN..)
        .and_then(|prepared| PreparedKey::ref_from_bytes(prepared).ok())
        .ok_or(ProgramError::InvalidAccountData)?;
    let signature = Signature::ref_from_bytes(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    key.verify(&signed(entry.message), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
