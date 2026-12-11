//! DKKW25 one-time Winternitz, through its verifier program. Sign through
//! `solana_winternitz::SigningKey`: each key permits one signing attempt,
//! including failed salt sampling.

use crate::{create_initialize_instruction, Scheme};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_winternitz::IDENTITY_LEN;

/// Winternitz. The identity is the first key, for good. The account stores
/// the key that signs next, and every advance carries the one after it as
/// its next key.
pub const WINTERNITZ: Scheme = vector_winternitz::ID;

/// Initialize a stable account with its first signing key.
pub fn create_initialize_winternitz(
    payer: &Address,
    public_key: &[u8; IDENTITY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &WINTERNITZ, public_key)
}
