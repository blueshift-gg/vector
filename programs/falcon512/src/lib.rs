//! The Falcon-512 verifier for Vector adapter accounts.
//!
//! Its one instruction, `Verify`, fails unless the account's key signed the
//! digest in its entry of an `Advance`. It writes nothing and needs no
//! signer: what it says is only worth something to the `Advance` after it,
//! which checks it was asked about the right account, entry and digest. See
//! [`vector_verifier`].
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
use vector_verifier::{signed, Entry, Lengths};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::nostd_panic_handler!();

// A placeholder until the program has its deployment key.
declare_id!("EziKVYLrMyDsHi8TLtKD6LQEkwAEa8eyCrywGJAL2CfJ");

/// Length of the identity: the prepared public key.
pub const IDENTITY_LEN: usize = FALCON_512_PREPARED_PUBKEY_LEN;

/// The identity of a wire public key: what its account stores.
pub fn prepare(
    wire_pubkey: &[u8; FALCON_512_PUBKEY_LEN],
) -> Result<[u8; IDENTITY_LEN], ProgramError> {
    let key = Falcon512Pubkey::<false>::from_bytes(*wire_pubkey);
    Ok(*key.try_prepare_pubkey()?.as_bytes())
}

/// What an account of this verifier stores as its lengths: the key never
/// changes.
pub const LENGTHS: Lengths = Lengths {
    next_key: 0,
    signature: FALCON_512_SIGNATURE_LEN,
};

/// `Verify`, the program's one instruction: see [`vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s digest. The key never
/// changes, so an entry with a next key is refused.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // Read in place, as 16-bit coefficients: the adapter keeps the identity
    // aligned. Every coefficient in range, or it is not a key.
    let key = Falcon512PreparedPubkey::<false>::try_from_slice(identity)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let signature = Falcon512Signature::try_from_slice(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    if entry.next_key.is_empty() && signature.verify_with_prepared(&signed(entry.digest), key) {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}
