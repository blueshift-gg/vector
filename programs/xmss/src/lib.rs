//! The DKKW25 XMSS verifier for Vector accounts.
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
use solana_vector_verifier::{signed, Entry};
use solana_xmss::{Signature, VerifyingKey, LEAVES, PUBLIC_KEY_LEN};

#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    pinocchio::program_entrypoint!(super::process_instruction);
    // Nothing allocates: every buffer is on the stack. An allocation panics.
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

// A placeholder until the program has its deployment key.
declare_id!("DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P");

/// Length of the identity: the key, then the lowest leaf that may sign next.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN + 4;

/// What an account stores: `public_key`, and `next_leaf`, the lowest leaf of
/// it that may sign next. An advance signed with leaf `n` carries the same
/// key with `n + 1`, or another key with 0. An account is created with its
/// first key at leaf 0.
pub fn identity(public_key: &[u8; PUBLIC_KEY_LEN], next_leaf: u32) -> [u8; IDENTITY_LEN] {
    let mut identity = [0; IDENTITY_LEN];
    identity[..PUBLIC_KEY_LEN].copy_from_slice(public_key);
    identity[PUBLIC_KEY_LEN..].copy_from_slice(&next_leaf.to_le_bytes());
    identity
}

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

/// `Verify`, the program's one instruction: see [`solana_vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    solana_vector_verifier::verify(accounts, instruction_data, verify)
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
        .verify(&hash(&signed(entry.message)), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;

    // The next leaf always moves: there is always a next identity.
    let (next_key, next) = entry
        .next_key
        .and_then(|next_key| next_key.split_last_chunk::<4>())
        .ok_or(ProgramError::InvalidInstructionData)?;
    // This key moves to its next leaf; another starts at its first.
    let expected = if next_key == key {
        signature.leaf() + 1
    } else {
        0
    };
    if expected >= LEAVES {
        return Err(XmssError::TreeExhausted.into());
    }
    if u32::from_le_bytes(*next) != expected {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(())
}
