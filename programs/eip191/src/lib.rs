//! The EIP-191 verifier for Vector accounts: secp256k1 ECDSA in an
//! "Ethereum Signed Message" envelope, so any Ethereum wallet's
//! `personal_sign` produces a signature.
//!
//! The identity is the 20-byte Ethereum address: the last 20 bytes of the
//! public key's keccak. What is signed is `"vector:" || digest`, 39 bytes. A
//! signature is the 65-byte `(r, s, v)`; `v` is the recovery id, 0 or 1, or
//! as wallets return it, 27 or 28.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;
use solana_nostd_keccak::{hash, hashv};
use vector_verifier::{signed, Entry};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::nostd_panic_handler!();

// A placeholder until the program has its deployment key.
declare_id!("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/// Length of the identity: the Ethereum address.
pub const IDENTITY_LEN: usize = 20;

/// `Verify`, the program's one instruction: see [`vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key of the address `identity` signed `entry`'s digest.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    // The key never changes.
    if entry.next_key.is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [rs @ .., v]: &[u8; 65] = entry
        .signature
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    let envelope = hashv(&[b"\x19Ethereum Signed Message:\n39", &signed(entry.message)]);
    // The recovery id, 0 to 3, or as wallets return it, 27 more.
    let recovery_id = match *v {
        0..=3 => *v,
        27..=30 => *v - 27,
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    let public_key = secp256k1_recover(&envelope, recovery_id, rs)
        .ok_or(ProgramError::MissingRequiredSignature)?;
    if hash(&public_key)[12..] == *identity {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}

/// `sol_secp256k1_recover`: the 64-byte public key (`x || y`) that made
/// `signature` over `hash`. Off chain, what the runtime runs for it, which
/// accepts a high-S signature.
fn secp256k1_recover(hash: &[u8; 32], recovery_id: u8, signature: &[u8; 64]) -> Option<[u8; 64]> {
    #[cfg(target_os = "solana")]
    {
        let mut public_key = core::mem::MaybeUninit::<[u8; 64]>::uninit();
        // SAFETY: the syscall reads 32 and 64 bytes and writes 64.
        let rc = unsafe {
            pinocchio::syscalls::sol_secp256k1_recover(
                hash.as_ptr(),
                recovery_id.into(),
                signature.as_ptr(),
                public_key.as_mut_ptr().cast(),
            )
        };
        // SAFETY: on success the syscall wrote all 64 bytes.
        (rc == 0).then(|| unsafe { public_key.assume_init() })
    }

    #[cfg(not(target_os = "solana"))]
    {
        let recovery_id = libsecp256k1::RecoveryId::parse(recovery_id).ok()?;
        let signature = libsecp256k1::Signature::parse_standard(signature).ok()?;
        let public_key = libsecp256k1::recover(
            &libsecp256k1::Message::parse(hash),
            &signature,
            &recovery_id,
        )
        .ok()?;
        public_key.serialize()[1..].try_into().ok()
    }
}
