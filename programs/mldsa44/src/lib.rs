//! The ML-DSA-44 (FIPS 204) verifier for Vector accounts, with SHAKE128/256
//! and an empty context. See [`vector_verifier`].
//!
//! Verifying against the 1,312-byte public key expands it first, at about a
//! million compute units. So a key is prepared once, by `Prepare`, into an
//! account of this program, and `Verify` reads it there.
//!
//! The identity is the public key's 64-byte hash (`tr` in FIPS 204), which
//! a prepared key ends with. A vector account names the key by it, and any
//! account that holds that key prepared will do: only `Prepare` writes one,
//! from the key itself.
//!
//! The two instructions are told apart by the length of their data.
//!
//! # Prepare
//!
//! Accounts:
//!
//! 1. key: [signer, mut]  of this program, [`PREPARED_LEN`] bytes: created
//!    by a System `CreateAccount` in the same transaction, which it signs
//!    too, so no one writes it in between
//!
//! Parameters: the public key, [`PUBLIC_KEY_LEN`] bytes.
//!
//! # Verify
//!
//! Accounts:
//!
//! 1. vector
//! 2. key: the prepared key
//!
//! Parameters: an [`Entry`]. A signature is 2,420 bytes, over `"vector:" ||
//! digest`.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;
use solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, Signature, VerifyingKey};
use vector_verifier::{signed, Entry};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::nostd_panic_handler!();

// A placeholder until the program has its deployment key.
declare_id!("8pDjwAqThtE93dqcF4oa9ijsnQyiZV7qBcTuqJ6Hh59x");

/// A prepared key, with SHAKE128/256 as FIPS 204 specifies.
pub type PreparedKey = PreparedVerifyingKey<false>;

/// Length of the public key `Prepare` takes.
pub const PUBLIC_KEY_LEN: usize = VerifyingKey::<false>::BYTE_LEN;

/// Length of a key account: the prepared key.
pub const PREPARED_LEN: usize = PreparedKey::BYTE_LEN;

/// Length of the identity: the public key's hash.
pub const IDENTITY_LEN: usize = 64;

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match VerifyingKey::ref_from_bytes(instruction_data) {
        // As long as a public key, which no `Entry` of a signature is.
        Ok(public_key) => prepare(program_id, accounts, public_key),
        Err(_) => verify(program_id, accounts, instruction_data),
    }
}

/// `Prepare`: expand `public_key` into the key account.
fn prepare(
    program_id: &Address,
    accounts: &mut [AccountView],
    public_key: &VerifyingKey<false>,
) -> ProgramResult {
    let [key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !key.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !key.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let mut data = key.try_borrow_mut()?;
    // Written in place: a prepared key is too big for the stack.
    let prepared =
        PreparedKey::mut_from_bytes(&mut data).map_err(|_| ProgramError::InvalidAccountData)?;
    public_key.prepare_into(prepared);
    Ok(())
}

/// `Verify`: see [`vector_verifier::verify`], with the key account second.
fn verify(program_id: &Address, accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    let key = accounts.get(1).ok_or(ProgramError::NotEnoughAccountKeys)?;
    // Only `Prepare` writes an account of this program.
    if !key.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let key = key.try_borrow()?;
    // Read in place, as 32-bit coefficients: account data is aligned.
    let key = PreparedKey::ref_from_bytes(&key).map_err(|_| ProgramError::InvalidAccountData)?;
    vector_verifier::verify(accounts, data, |identity, entry| {
        check(key, identity, entry)
    })
}

/// Check that `key` is the key `identity` names, and that it signed
/// `entry`'s digest.
pub fn check(key: &PreparedKey, identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    if identity != key.public_key_hash() {
        return Err(ProgramError::InvalidAccountData);
    }
    let signature = Signature::ref_from_bytes(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    key.verify(&signed(entry.digest), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
