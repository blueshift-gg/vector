//! DKKW25 one-time Winternitz, through its verifier program. Sign through
//! `solana_winternitz::SigningKey`: each key permits one signing attempt,
//! including failed salt sampling.

use pinocchio::ProgramResult;
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{
    adapter_identity, adapter_scheme, create_initialize_instruction, verified_advance, Scheme,
};
use vector_winternitz::{verify, IDENTITY_LEN, LENGTHS};

/// The Winternitz verifier program.
pub use vector_winternitz::ID as WINTERNITZ_VERIFIER;

/// Winternitz. The identity is [`winternitz_identity`] of the first key, for
/// good. The account stores the key that signs next, and every advance
/// carries the one after it as its next key.
pub const WINTERNITZ: Scheme = adapter_scheme(IDENTITY_LEN, LENGTHS, advance);

fn advance(
    stored: &mut [u8],
    nonce: &mut [u8; 32],
    message: &[u8; 32],
    address: &[u8; 32],
    data: &mut &[u8],
) -> ProgramResult {
    verified_advance(LENGTHS, verify, stored, nonce, message, address, data)
}

/// The identity of the account whose first key is `public_key`.
pub fn winternitz_identity(public_key: &[u8; IDENTITY_LEN]) -> Vec<u8> {
    adapter_identity(&WINTERNITZ_VERIFIER, LENGTHS, public_key)
}

/// Initialize a stable account with its first signing key.
pub fn create_initialize_winternitz(
    payer: &Address,
    public_key: &[u8; IDENTITY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &WINTERNITZ, &winternitz_identity(public_key))
}
