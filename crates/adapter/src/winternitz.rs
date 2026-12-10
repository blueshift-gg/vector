//! DKKW25 one-time Winternitz, through its verifier program. Sign through
//! `solana_winternitz::SigningKey`: each key permits one signing attempt,
//! including failed salt sampling.

use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{create_initialize_instruction, Scheme};
use vector_winternitz::{verify, IDENTITY_LEN};

/// The Winternitz verifier program.
pub use vector_winternitz::ID as WINTERNITZ_VERIFIER;

/// Winternitz. The identity is the first key, for good. The account stores
/// the key that signs next, and every advance carries the one after it as
/// its next key.
pub const WINTERNITZ: Scheme = Scheme {
    verifier: WINTERNITZ_VERIFIER,
    verify,
};

/// Initialize a stable account with its first signing key.
pub fn create_initialize_winternitz(
    payer: &Address,
    public_key: &[u8; IDENTITY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &WINTERNITZ, public_key)
}
