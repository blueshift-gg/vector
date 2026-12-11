//! The ML-DSA-44 (FIPS 204) verifier for Vector accounts, with SHAKE128/256
//! and an empty context. See [`vector_verifier`].
//!
//! Verifying against the 1,312-byte public key expands it first, at about a
//! million compute units. So the identity is the key already expanded, its
//! prepared form: 20,544 bytes, more than a transaction carries.
//!
//! `Prepare` expands a public key into a scratch account of this program,
//! Vector's `Initialize` copies it from there into the vector account, and
//! `Close` returns the scratch account's lamports: one transaction, signed
//! by the scratch account, so no one else writes or closes it.
//!
//! Vector does not check that an identity is the expansion of a public
//! key. It need not: the address of an account commits to its identity, so
//! an account is of a key only if its address is the one that key's
//! expansion gives. Any other identity is a key of its creator's own
//! making.
//!
//! The three instructions are told apart by the length of their data.
//!
//! # Prepare
//!
//! Accounts:
//!
//! 1. scratch: [signer, mut]  of this program, [`IDENTITY_LEN`] bytes
//!
//! Parameters: the public key, [`PUBLIC_KEY_LEN`] bytes.
//!
//! # Close
//!
//! Accounts:
//!
//! 1. scratch:  [signer, mut]
//! 2. receiver: [mut]
//!
//! Parameters: none.
//!
//! # Verify
//!
//! See [`vector_verifier::verify`]. A signature is 2,420 bytes, over
//! `"vector:" || digest`.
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
type PreparedKey = PreparedVerifyingKey<false>;

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = VerifyingKey::<false>::BYTE_LEN;

/// Length of the identity: the prepared key.
pub const IDENTITY_LEN: usize = PreparedKey::BYTE_LEN;

/// The identity of a public key: what its account stores.
#[cfg(not(target_os = "solana"))]
pub fn prepare(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; IDENTITY_LEN] {
    VerifyingKey::<false>::from_bytes(public_key)
        .prepare()
        .to_bytes()
}

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.is_empty() {
        return close_scratch(accounts);
    }
    match VerifyingKey::ref_from_bytes(instruction_data) {
        // As long as a public key, which no `Entry` of a signature is.
        Ok(public_key) => prepare_scratch(program_id, accounts, public_key),
        Err(_) => vector_verifier::verify(accounts, instruction_data, verify),
    }
}

/// `Prepare`: expand `public_key` into the scratch account.
fn prepare_scratch(
    program_id: &Address,
    accounts: &mut [AccountView],
    public_key: &VerifyingKey<false>,
) -> ProgramResult {
    let [scratch] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !scratch.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !scratch.owned_by(program_id) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let mut data = scratch.try_borrow_mut()?;
    // Written in place: a prepared key is too big for the stack.
    let prepared =
        PreparedKey::mut_from_bytes(&mut data).map_err(|_| ProgramError::InvalidAccountData)?;
    public_key.prepare_into(prepared);
    Ok(())
}

/// `Close`: send the scratch account's lamports to the receiver. The
/// runtime refuses to debit an account that is not this program's.
fn close_scratch(accounts: &mut [AccountView]) -> ProgramResult {
    let [scratch, receiver] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !scratch.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let lamports = receiver
        .lamports()
        .checked_add(scratch.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    scratch.set_lamports(0);
    receiver.set_lamports(lamports);
    Ok(())
}

/// Check that the key `identity` signed `entry`'s digest.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    // Read in place, as 32-bit coefficients: the header keeps the identity
    // aligned.
    let key =
        PreparedKey::ref_from_bytes(identity).map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = Signature::ref_from_bytes(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    key.verify(&signed(entry.message), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
