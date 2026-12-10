//! The DKKW25 XMSS verifier for Vector adapter accounts.
//!
//! A key signs once per leaf of its tree. The identity is `key || next_leaf`
//! (u32 LE): the key, and the lowest leaf that may sign next. Every
//! `Advance` replaces it, with the same key and the leaf after the one that
//! signed, or with another key at leaf 0. After the last leaf the key must
//! change. What is signed is the SHA-256 of `"vector:" || digest`.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;
use solana_nostd_sha256::hash;
use solana_xmss::{Signature, VerifyingKey, LEAVES, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use vector_verifier::{signed, Entry, Lengths};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::nostd_panic_handler!();

// A placeholder until the program has its deployment key.
declare_id!("DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P");

/// Length of the identity: the key, then the lowest leaf that may sign next.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN + 4;

/// What an account of this verifier stores as its lengths: the next
/// identity replaces the whole of it.
pub const LENGTHS: Lengths = Lengths {
    next_key: IDENTITY_LEN,
    signature: SIGNATURE_LEN,
};

/// The program's own errors, as `ProgramError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum XmssError {
    /// The signature's leaf has signed before.
    LeafUsed,
    /// The tree's last leaf signed, and the key was not replaced.
    TreeExhausted,
}

impl From<XmssError> for ProgramError {
    fn from(error: XmssError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

/// `Verify`, the program's one instruction: see [`vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_verifier::verify(accounts, instruction_data, LENGTHS, verify)
}

/// Check that the key of `identity` signed `entry`'s digest with a leaf not
/// used before, and that the next identity moves past that leaf or starts
/// another key.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    let (key, next_leaf) = identity
        .split_last_chunk::<4>()
        .ok_or(ProgramError::InvalidAccountData)?;
    // Read in place: a signature is too big for the stack.
    let signature = Signature::ref_from_bytes(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    if signature.leaf() < u32::from_le_bytes(*next_leaf) {
        return Err(XmssError::LeafUsed.into());
    }
    VerifyingKey::ref_from_bytes(key)
        .map_err(|_| ProgramError::InvalidAccountData)?
        .verify(&hash(&signed(entry.digest)), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;

    let (next_key, next) = entry
        .next_key
        .split_last_chunk::<4>()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let next = u32::from_le_bytes(*next);
    if next_key != key {
        // Another key: its leaves are all unused.
        return if next == 0 {
            Ok(())
        } else {
            Err(ProgramError::InvalidInstructionData)
        };
    }
    if signature.leaf() + 1 >= LEAVES {
        return Err(XmssError::TreeExhausted.into());
    }
    if next == signature.leaf() + 1 {
        Ok(())
    } else {
        Err(ProgramError::InvalidInstructionData)
    }
}
