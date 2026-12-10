//! The scheme/program/account primitives shared by every scheme: the
//! [`Scheme`] descriptor, the program's [`VectorAccount`] header, and
//! canonical PDA derivation. Per-scheme details (identity derivation,
//! signing, init builders) live in [`crate::schemes`].

use pinocchio::{error::ProgramError, ProgramResult};
use sha2::{Digest as Sha2Digest, Sha256};
use solana_address::{address, Address};
use vector::schemes::adapter;

/// The program's own errors, as `ProgramError::Custom`.
pub use vector::error::VectorError;
/// What a key signs, and how an `Advance` expires: `"vector:" || digest`.
pub use vector::scheme::{signed, NEVER_EXPIRES, SIGNED_LEN, SIGNED_PREFIX, VALID_UNTIL_LEN};
/// A nonce account, as the program defines it.
pub use vector::state::NonceAccount;
/// The account header, as the program defines it.
pub use vector::state::VectorAccount;
/// The Vector program: one program for every signing scheme.
pub use vector::ID as PROGRAM_ID;
pub const SYSTEM_PROGRAM_ID: Address = address!("11111111111111111111111111111111");
pub const INSTRUCTIONS_SYSVAR_ID: Address = address!("Sysvar1nstructions1111111111111111111111111");

pub const INITIALIZE_DISCRIMINATOR: u8 = *vector::Initialize::DISCRIMINATOR;
pub const ADVANCE_DISCRIMINATOR: u8 = *vector::Advance::DISCRIMINATOR;
pub const CLOSE_DISCRIMINATOR: u8 = *vector::Close::DISCRIMINATOR;
pub const WITHDRAW_DISCRIMINATOR: u8 = *vector::Withdraw::DISCRIMINATOR;
pub const PASSTHROUGH_DISCRIMINATOR: u8 = *vector::Passthrough::DISCRIMINATOR;
pub const INITIALIZE_NONCE_DISCRIMINATOR: u8 = *vector::InitializeNonce::DISCRIMINATOR;

pub use vector::state::{NONCE_TAG, VECTOR_SEED as VECTOR_PDA_SEED};

/// Everything a client needs to use one signing scheme: its scheme byte and
/// lengths, as the program defines them. The concrete instances live in
/// [`crate::schemes`].
pub use vector::scheme::{Advance, Scheme};

/// The scheme byte of an adapter account, whose signature a verifier program
/// checks; where a `Verify` is pointed in it; and what the two programs
/// agree on.
pub use vector::schemes::adapter::{ID as ADAPTER, STATE as ADAPTER_STATE};
pub use vector_verifier::{Entry, Lengths, Pointer};

/// The [`Scheme`] of a verifier's accounts, from the length of its identity
/// and its lengths. `advance` is [`verified_advance`] with the verifier's
/// own check, so that verifying offline checks the signature too.
pub const fn adapter_scheme(identity_len: usize, lengths: Lengths, advance: Advance) -> Scheme {
    Scheme {
        advance,
        ..adapter::of(identity_len, lengths)
    }
}

/// One adapter account's part of an advance, as its two programs run it:
/// the verifier's `verify` of the identity and the entry, then the Vector
/// program's own part.
pub fn verified_advance(
    lengths: Lengths,
    verify: fn(&[u8], &Entry) -> ProgramResult,
    stored: &mut [u8],
    nonce: &mut [u8; 32],
    message: &[u8; 32],
    address: &[u8; 32],
    data: &mut &[u8],
) -> ProgramResult {
    // The verifier refuses an account that stores other lengths than its own.
    let identity = stored
        .get(ADAPTER_STATE - VectorAccount::HEADER_LEN..)
        .and_then(Lengths::split)
        .and_then(|(stored, identity)| (stored == lengths).then_some(identity))
        .ok_or(ProgramError::InvalidAccountData)?;
    let entry = Entry::take(&mut &**data, lengths).ok_or(ProgramError::InvalidInstructionData)?;
    verify(identity, &entry)?;
    let scheme = adapter::of(identity.len(), lengths);
    (scheme.advance)(stored, nonce, message, address, data)
}

/// The identity of an adapter account: `verifier || lengths || key`, what
/// the account stores. The address commits to all of it.
pub fn adapter_identity(verifier: &Address, lengths: Lengths, key: &[u8]) -> Vec<u8> {
    let lengths = lengths.to_bytes().expect("lengths fit a u16");
    [verifier.as_ref(), &lengths, key].concat()
}

/// The PDA seed for an identity: its SHA-256, for every scheme.
pub fn vector_seed(identity: &[u8]) -> [u8; 32] {
    Sha256::digest(identity).into()
}

/// Derive the canonical `(vector_pda, bump)` for a scheme + identity.
/// Seeds: `["vector", [scheme], sha256(identity)]`.
pub fn find_vector_pda(scheme: &Scheme, identity: &[u8]) -> (Address, u8) {
    assert_eq!(
        identity.len(),
        scheme.identity_len,
        "identity length mismatch"
    );
    Address::find_program_address(
        &[VECTOR_PDA_SEED, &[scheme.id], &vector_seed(identity)],
        &PROGRAM_ID,
    )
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
