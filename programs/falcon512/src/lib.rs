//! The Falcon-512 verifier for Vector accounts. See [`vector_verifier`].
//!
//! The identity is the prepared public key: [`prepare`] of the 897-byte
//! wire key, so that verifying does not redo its NTT. The account stores it
//! as its owner gave it, and `Verify` refuses one that is not a key. A
//! signature is the compressed form, zero-padded to 666 bytes, over
//! `"vector:" || digest`.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;
use solana_falcon512::{
    Falcon512PreparedPubkey, Falcon512Pubkey, Falcon512Signature, FALCON_512_PREPARED_PUBKEY_LEN,
    FALCON_512_PUBKEY_LEN, FALCON_512_SIGNATURE_LEN,
};
use vector_verifier::{signed, Entry};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::nostd_panic_handler!();

// A placeholder until the program has its deployment key.
declare_id!("EziKVYLrMyDsHi8TLtKD6LQEkwAEa8eyCrywGJAL2CfJ");

/// Length of the wire public key.
pub const PUBLIC_KEY_LEN: usize = FALCON_512_PUBKEY_LEN;

/// Length of the identity: the prepared public key.
pub const IDENTITY_LEN: usize = FALCON_512_PREPARED_PUBKEY_LEN;

/// Length of a signature: the compressed form, zero-padded.
pub const SIGNATURE_LEN: usize = FALCON_512_SIGNATURE_LEN;

/// The identity of a wire public key: what its account stores.
pub fn prepare(
    wire_pubkey: &[u8; FALCON_512_PUBKEY_LEN],
) -> Result<[u8; IDENTITY_LEN], ProgramError> {
    let key = Falcon512Pubkey::<false>::from_bytes(*wire_pubkey);
    Ok(*key.try_prepare_pubkey()?.as_bytes())
}

/// `Verify`, the program's one instruction: see [`vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s digest.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    // Read in place, as 16-bit coefficients: the header keeps the identity
    // aligned. Every coefficient in range, or it is not a key.
    let key = Falcon512PreparedPubkey::<false>::try_from_slice(identity)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = Falcon512Signature::try_from_slice(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    if signature.verify_with_prepared(&signed(entry.message), key) {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}
