//! DKKW25 generalized XMSS, through its verifier program. Sign through
//! `solana_xmss::SigningKey`: each key permits 256 signing attempts,
//! including failed salt sampling.

use pinocchio::ProgramResult;
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{
    adapter_identity, adapter_scheme, create_initialize_instruction, verified_advance, Scheme,
};
use vector_xmss::{verify, IDENTITY_LEN, LENGTHS};

/// The XMSS verifier program.
pub use vector_xmss::ID as XMSS_VERIFIER;

/// Length of an XMSS public key.
pub const XMSS_PUBLIC_KEY_LEN: usize = IDENTITY_LEN - 4;

/// XMSS. The identity is [`xmss_identity`] of the first key, for good. The
/// account stores the key and the lowest leaf that may sign next, and every
/// advance carries what they become ([`xmss_next_key`]) as its next key.
pub const XMSS: Scheme = adapter_scheme(IDENTITY_LEN, LENGTHS, advance);

fn advance(
    stored: &mut [u8],
    nonce: &mut [u8; 32],
    message: &[u8; 32],
    address: &[u8; 32],
    data: &mut &[u8],
) -> ProgramResult {
    verified_advance(LENGTHS, verify, stored, nonce, message, address, data)
}

/// What an XMSS account stores: `public_key`, and `next_leaf`, the lowest
/// leaf of it that may sign next. An advance signed with leaf `n` carries
/// the same key with `n + 1`, or another key with 0.
pub fn xmss_next_key(public_key: &[u8; XMSS_PUBLIC_KEY_LEN], next_leaf: u32) -> [u8; IDENTITY_LEN] {
    let mut next = [0; IDENTITY_LEN];
    next[..XMSS_PUBLIC_KEY_LEN].copy_from_slice(public_key);
    next[XMSS_PUBLIC_KEY_LEN..].copy_from_slice(&next_leaf.to_le_bytes());
    next
}

/// The identity of the account whose first key is `public_key`.
pub fn xmss_identity(public_key: &[u8; XMSS_PUBLIC_KEY_LEN]) -> Vec<u8> {
    adapter_identity(&XMSS_VERIFIER, LENGTHS, &xmss_next_key(public_key, 0))
}

/// Initialize a stable account with its first signing key.
pub fn create_initialize_xmss(
    payer: &Address,
    public_key: &[u8; XMSS_PUBLIC_KEY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &XMSS, &xmss_identity(public_key))
}
