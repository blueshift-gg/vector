//! What every scheme shares: the [`Scheme`] descriptor, the program's
//! [`VectorAccount`] header, and canonical PDA derivation.

use pinocchio::ProgramResult;
use sha2::{Digest as Sha2Digest, Sha256};
use solana_address::{address, Address};
use vector::state::VECTOR_SEED;

/// The program's own errors, as `ProgramError::Custom`.
pub use vector::error::VectorError;
/// A nonce account, as the program defines it.
pub use vector::state::NonceAccount;
/// The account header, as the program defines it.
pub use vector::state::VectorAccount;
/// The Vector program: one program for every signing scheme.
pub use vector::ID as PROGRAM_ID;
/// Most signers one `Passthrough` takes.
pub use vector::MAX_SIGNERS as MAX_PASSTHROUGH_SIGNERS;
/// How an `Advance` expires.
pub use vector::NEVER_EXPIRES;
/// What a key signs, `"vector:" || digest`, and what a `Verify` carries.
pub use vector_verifier::{signed, Entry, SIGNED_LEN, SIGNED_PREFIX};
/// An advance's `valid_until` for an optional last slot: [`NEVER_EXPIRES`]
/// for `None`.
pub fn expiry(valid_until: Option<u64>) -> u64 {
    valid_until.unwrap_or(NEVER_EXPIRES)
}

pub const SYSTEM_PROGRAM_ID: Address = address!("11111111111111111111111111111111");
pub const INSTRUCTIONS_SYSVAR_ID: Address = address!("Sysvar1nstructions1111111111111111111111111");

pub const INITIALIZE_DISCRIMINATOR: u8 = *vector::Initialize::DISCRIMINATOR;
pub const ADVANCE_DISCRIMINATOR: u8 = *vector::Advance::DISCRIMINATOR;
pub const CLOSE_DISCRIMINATOR: u8 = *vector::Close::DISCRIMINATOR;
pub const WITHDRAW_DISCRIMINATOR: u8 = *vector::Withdraw::DISCRIMINATOR;
pub const PASSTHROUGH_DISCRIMINATOR: u8 = *vector::Passthrough::DISCRIMINATOR;
pub const INITIALIZE_NONCE_DISCRIMINATOR: u8 = *vector::InitializeNonce::DISCRIMINATOR;

/// A signing scheme: the verifier program that checks its signatures, and
/// that program's own check, so that verifying offline cannot disagree with
/// it. The concrete instances live in the `vector-adapter` crate.
#[derive(Clone, Copy, Debug)]
pub struct Scheme {
    /// The verifier program. An account's address commits to it.
    pub verifier: Address,
    /// Check that `key` signed `entry`'s digest and may become its next
    /// key. `key` is what the account stores after its header.
    pub verify: fn(key: &[u8], entry: &Entry) -> ProgramResult,
}

/// The PDA seed of the account of `scheme` and `identity`: the SHA-256 of
/// the verifier and the identity.
pub fn vector_seed(scheme: &Scheme, identity: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(scheme.verifier)
        .chain_update(identity)
        .finalize()
        .into()
}

/// Derive the canonical `(vector_pda, bump)` for a scheme and the identity
/// its account is created with: what the account first stores after its
/// header. Seeds: `["vector", sha256(verifier || identity)]`.
pub fn find_vector_pda(scheme: &Scheme, identity: &[u8]) -> (Address, u8) {
    Address::find_program_address(&[VECTOR_SEED, &vector_seed(scheme, identity)], &PROGRAM_ID)
}

/// What a signature over a nonce account is over, in place of a nonce:
/// `SHA256(nonce account's nonce || vector's own nonce)`. Moving the vector's
/// own nonce changes it for every nonce account of the vector.
pub fn signed_nonce(nonce_account_nonce: &[u8; 32], vector_nonce: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(nonce_account_nonce)
        .chain_update(vector_nonce)
        .finalize()
        .into()
}

/// Derive the vector account's system PDA, `[vector]`, and its bump. It
/// belongs to the System program; a passthrough can sign as it.
pub fn find_system_pda(vector: &Address) -> (Address, u8) {
    Address::find_program_address(&[vector.as_ref()], &PROGRAM_ID)
}
