//! Falcon-512, through its verifier program. The key is the 897-byte wire
//! public key. Signing is left to the caller, with `pqcrypto-falcon` or
//! another Falcon signer: sign [`signed`](crate::signed) of the digest, pad
//! it to 666 bytes, and pass [`adapter_signature`](crate::adapter_signature)
//! of the two to the advance, after the
//! [`create_verify_instructions`](crate::create_verify_instructions).

use solana_address::Address;
use solana_instruction::Instruction;
use vector_falcon512::{IDENTITY_LEN, LENGTHS};

use crate::instructions::create_initialize_instruction;
use crate::scheme::{adapter_identity, adapter_scheme, Scheme};

/// The Falcon-512 verifier program.
pub use vector_falcon512::ID as FALCON512_VERIFIER;

/// Falcon-512. The identity is [`falcon512_identity`] of the wire public
/// key, which the account stores as given.
pub const FALCON512: Scheme = adapter_scheme(IDENTITY_LEN, LENGTHS);

/// The identity of the account of a Falcon-512 key.
pub fn falcon512_identity(wire_pubkey: &[u8; IDENTITY_LEN]) -> Vec<u8> {
    adapter_identity(&FALCON512_VERIFIER, LENGTHS, wire_pubkey)
}

/// Initialize a Falcon-512 vector account. `wire_pubkey` is the standard
/// 897-byte Falcon public key.
pub fn create_initialize_falcon512(
    payer: &Address,
    wire_pubkey: &[u8; IDENTITY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &FALCON512, &falcon512_identity(wire_pubkey))
}
