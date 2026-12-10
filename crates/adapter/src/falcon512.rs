//! Falcon-512, through its verifier program. The account stores the
//! prepared form of the 897-byte wire public key. Signing is left to the
//! caller, with `pqcrypto-falcon` or another Falcon signer: sign [`signed`]
//! of the digest, pad it to 666 bytes, and pass [`adapter_signature`] of the
//! two to the advance, after the [`create_verify_instructions`].
//!
//! [`signed`]: vector_core::signed
//! [`adapter_signature`]: vector_core::adapter_signature
//! [`create_verify_instructions`]: vector_core::create_verify_instructions

use pinocchio::{error::ProgramError, ProgramResult};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{
    adapter_identity, adapter_scheme, create_initialize_instruction, verified_advance, Scheme,
};
use vector_falcon512::{prepare, verify, IDENTITY_LEN, LENGTHS};

/// The Falcon-512 verifier program.
pub use vector_falcon512::ID as FALCON512_VERIFIER;

/// Length of the wire public key.
pub const FALCON512_PUBKEY_LEN: usize = 897;

/// Falcon-512. The identity is [`falcon512_identity`] of the wire public
/// key, which the account stores as given.
pub const FALCON512: Scheme = adapter_scheme(IDENTITY_LEN, LENGTHS, advance);

fn advance(
    stored: &mut [u8],
    nonce: &mut [u8; 32],
    message: &[u8; 32],
    address: &[u8; 32],
    data: &mut &[u8],
) -> ProgramResult {
    verified_advance(LENGTHS, verify, stored, nonce, message, address, data)
}

/// The identity of the account of a Falcon-512 key: its verifier, its
/// lengths and the prepared key. Fails for a key that is not one.
pub fn falcon512_identity(
    wire_pubkey: &[u8; FALCON512_PUBKEY_LEN],
) -> Result<Vec<u8>, ProgramError> {
    Ok(adapter_identity(
        &FALCON512_VERIFIER,
        LENGTHS,
        &prepare(wire_pubkey)?,
    ))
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
