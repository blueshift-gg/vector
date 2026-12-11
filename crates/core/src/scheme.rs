//! What every scheme shares: [`Scheme`], the program's [`VectorAccount`]
//! header, and canonical PDA derivation.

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
/// What a key signs: `"vector:" || message`.
pub use vector_verifier::{signed, SIGNED_LEN, SIGNED_PREFIX};

pub const SYSTEM_PROGRAM_ID: Address = address!("11111111111111111111111111111111");
pub const INSTRUCTIONS_SYSVAR_ID: Address = address!("Sysvar1nstructions1111111111111111111111111");

pub const INITIALIZE_DISCRIMINATOR: u8 = *vector::Initialize::DISCRIMINATOR;
pub const ADVANCE_DISCRIMINATOR: u8 = *vector::Advance::DISCRIMINATOR;
pub const CLOSE_DISCRIMINATOR: u8 = *vector::Close::DISCRIMINATOR;
pub const CLOSE_NONCE_DISCRIMINATOR: u8 = *vector::CloseNonce::DISCRIMINATOR;
pub const WITHDRAW_DISCRIMINATOR: u8 = *vector::Withdraw::DISCRIMINATOR;
pub const PASSTHROUGH_DISCRIMINATOR: u8 = *vector::Passthrough::DISCRIMINATOR;
pub const INITIALIZE_NONCE_DISCRIMINATOR: u8 = *vector::InitializeNonce::DISCRIMINATOR;

/// A signing scheme is the verifier program that checks its signatures. An
/// account's address commits to it. Each verifier's module has its own:
/// [`ED25519`](crate::ED25519) and the others.
pub type Scheme = Address;

/// The PDA seed of the account of `scheme` and `identity`: the SHA-256 of
/// the verifier and the identity.
pub fn vector_seed(scheme: &Scheme, identity: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(scheme)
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

/// The nonce a signer signs over a nonce account, in place of its vector's
/// own: `SHA256(nonce account's nonce || vector's own nonce)`. Moving the
/// vector's own nonce changes it for every nonce account of the vector.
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
