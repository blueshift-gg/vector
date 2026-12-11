//! The MAYO-2 (NIST round 3) verifier for Vector accounts. A proof of
//! concept. See [`vector_verifier`].
//!
//! Verifying against the 2,928-byte public key expands it first, at about
//! 5.5 million compute units. So the identity is the public key and then
//! the key already expanded, its prepared form: 122,640 bytes.
//!
//! # Expand
//!
//! See [`vector_verifier`]. Returns the next 1,024 bytes of the prepared
//! key (the last piece is 928), computed from the public key in the
//! account, then nothing.
//!
//! # Verify
//!
//! See [`vector_verifier::verify`]. A signature is 239 bytes, over
//! `"vector:" || message`.
#![no_std]

use pinocchio::{cpi::set_return_data, error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;
use solana_mayo2::{
    Mayo2PreparedPubkey, Mayo2Pubkey, Mayo2Signature, MAYO2_PREPARED_PUBKEY_LEN, MAYO2_PUBKEY_LEN,
};
use vector_verifier::{created_with, signed, Entry, EXPAND_LEN, IDENTITY};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    pinocchio::program_entrypoint!(super::process_instruction);
    // Nothing allocates: every buffer is on the stack. An allocation panics.
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

// A placeholder until the program has its deployment key.
declare_id!("AFfnHqi4QiMkAYgT1dzDNVmETcdyKAZtZFzujjq4K7hx");

/// Length of a public key: what an account is created with.
pub const PUBLIC_KEY_LEN: usize = MAYO2_PUBKEY_LEN;

/// Length of the identity: the public key, then the prepared key.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN + MAYO2_PREPARED_PUBKEY_LEN;

// The prepared key is read in place, as 64-bit words, so it starts at a
// multiple of 8 in the account.
const _: () = assert!((IDENTITY + PUBLIC_KEY_LEN).is_multiple_of(8));

/// One `Expand`'s worth of the prepared key, aligned as it is written.
#[repr(align(8))]
struct Piece([u8; EXPAND_LEN]);

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match accounts {
        [vector] => expand(program_id, vector),
        _ => vector_verifier::verify(accounts, instruction_data, verify),
    }
}

/// `Expand`: return what follows the identity `vector` holds so far.
fn expand(program_id: &Address, vector: &AccountView) -> ProgramResult {
    let account = vector.try_borrow()?;
    let (public_key, prepared) = account
        .get(IDENTITY..)
        .and_then(|identity| identity.split_at_checked(PUBLIC_KEY_LEN))
        .ok_or(ProgramError::InvalidAccountData)?;
    // Created with exactly the public key, so all that follows it is what
    // this returned: see `vector_verifier::created_with`.
    if !created_with(&account, program_id, public_key) {
        return Err(ProgramError::InvalidAccountData);
    }
    let public_key =
        Mayo2Pubkey::try_from_slice(public_key).map_err(|_| ProgramError::InvalidAccountData)?;

    // Vector appends exactly what this returns, so the prepared key so far
    // is whole pieces.
    let left = MAYO2_PREPARED_PUBKEY_LEN
        .checked_sub(prepared.len())
        .ok_or(ProgramError::InvalidAccountData)?;
    if left == 0 {
        return Ok(());
    }
    let mut piece = Piece([0; EXPAND_LEN]);
    let piece = &mut piece.0[..left.min(EXPAND_LEN)];
    public_key
        .prepare_range_into(prepared.len(), piece)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    set_return_data(piece);
    Ok(())
}

/// Check that the key `identity` signed `entry`'s message.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    // Read in place, as 64-bit words, after the public key.
    let key = identity
        .get(PUBLIC_KEY_LEN..)
        .and_then(|prepared| Mayo2PreparedPubkey::try_from_slice(prepared).ok())
        .ok_or(ProgramError::InvalidAccountData)?;
    let signature = Mayo2Signature::try_from_slice(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    match signature.verify_with_prepared(&signed(entry.message), key) {
        true => Ok(()),
        false => Err(ProgramError::MissingRequiredSignature),
    }
}
