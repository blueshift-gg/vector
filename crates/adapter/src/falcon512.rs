//! Falcon-512, through its verifier program. The account stores the
//! prepared form of the 897-byte wire public key. Signing is left to the
//! caller, with `pqcrypto-falcon` or another Falcon signer: sign [`signed`]
//! of the digest, zero-pad it to [`FALCON512_SIGNATURE_LEN`] bytes, and pass
//! it to [`create_advance_instructions`].
//!
//! [`signed`]: vector_core::signed
//! [`create_advance_instructions`]: vector_core::create_advance_instructions

use pinocchio::error::ProgramError;
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{create_initialize_instruction, Scheme};
use vector_falcon512::{prepare, verify, IDENTITY_LEN};

/// The Falcon-512 verifier program, and the lengths of the wire public key
/// and of a signature.
pub use vector_falcon512::{
    ID as FALCON512_VERIFIER, PUBLIC_KEY_LEN as FALCON512_PUBKEY_LEN,
    SIGNATURE_LEN as FALCON512_SIGNATURE_LEN,
};

/// Falcon-512. The identity is [`falcon512_identity`] of the wire public
/// key.
pub const FALCON512: Scheme = Scheme {
    verifier: FALCON512_VERIFIER,
    verify,
};

/// The identity of the account of a Falcon-512 key: the prepared key. Fails
/// for a key that is not one.
pub fn falcon512_identity(
    wire_pubkey: &[u8; FALCON512_PUBKEY_LEN],
) -> Result<[u8; IDENTITY_LEN], ProgramError> {
    prepare(wire_pubkey)
}

/// Initialize a Falcon-512 vector account. `wire_pubkey` is the standard
/// 897-byte Falcon public key.
pub fn create_initialize_falcon512(
    payer: &Address,
    wire_pubkey: &[u8; FALCON512_PUBKEY_LEN],
) -> Result<Instruction, ProgramError> {
    let identity = falcon512_identity(wire_pubkey)?;
    Ok(create_initialize_instruction(payer, &FALCON512, &identity))
}
