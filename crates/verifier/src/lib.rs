//! The contract between the Vector program and a verifier program.
//!
//! A vector account names a verifier: the program that checks its signing
//! scheme. Vector checks no signature itself.
//!
//! ```text
//! account:  header (112, the verifier in it) || identity
//! Verify:   digest (32) || 0, or 1 || next_key || signature
//! ```
//!
//! `Verify` is the verifier's instruction, with the vector account as its
//! first account. It fails unless `signature` is the identity's over
//! [`signed`] of `digest`, and the identity may become `next_key`. It writes
//! nothing.
//!
//! `Advance` checks the rest: that the instructions right before it are the
//! `Verify`s of its signers, each of its account's verifier, and that each
//! `digest` is the one this transaction makes. Both land or neither does.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, ProgramResult};

/// What every signature starts with. A key signs `vector:` and then the
/// digest, never the digest alone, so a signature made for some other
/// purpose over 32 bytes (a login challenge, say) is not an authorization.
pub const SIGNED_PREFIX: &[u8; 7] = b"vector:";

/// Length of [`signed`]: the prefix, then the digest.
pub const SIGNED_LEN: usize = SIGNED_PREFIX.len() + 32;

/// What a key signs for `digest`: `"vector:" || digest`. A scheme that signs a
/// fixed 32 bytes signs its SHA-256.
pub fn signed(digest: &[u8; 32]) -> [u8; SIGNED_LEN] {
    let mut signed = [0; SIGNED_LEN];
    signed[..SIGNED_PREFIX.len()].copy_from_slice(SIGNED_PREFIX);
    signed[SIGNED_PREFIX.len()..].copy_from_slice(digest);
    signed
}

/// Where the identity starts in a vector account, after its header. A
/// multiple of 8, as account data is aligned, so a verifier may read the
/// identity in place.
pub const IDENTITY: usize = 112;

/// The data of a `Verify`: one signer's part of an advance.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// What the signature is over, behind [`SIGNED_PREFIX`].
    pub digest: &'a [u8; 32],
    /// What the identity becomes, as long as the identity; `None` for one
    /// that stays. The digest covers it.
    pub next_key: Option<&'a [u8]>,
    pub signature: &'a [u8],
}

impl<'a> Entry<'a> {
    /// Read the data of a `Verify` for an identity of `identity_len` bytes.
    pub fn parse(data: &'a [u8], identity_len: usize) -> Option<Self> {
        let (digest, rest) = data.split_first_chunk()?;
        let (next_key, signature) = match rest.split_first()? {
            (0, signature) => (None, signature),
            (1, rest) => {
                let (next_key, signature) = rest.split_at_checked(identity_len)?;
                (Some(next_key), signature)
            }
            _ => return None,
        };
        Some(Self {
            digest,
            next_key,
            signature,
        })
    }
}

/// A verifier's `Verify`: `check` the identity of the vector account
/// against `data`, its [`Entry`].
///
/// Accounts:
///
/// 1. vector
///
/// Any account will do: what a `Verify` says is only worth something to the
/// `Advance` after it, which checks it was about its own account.
pub fn verify(
    accounts: &[AccountView],
    data: &[u8],
    check: impl FnOnce(&[u8], &Entry) -> ProgramResult,
) -> ProgramResult {
    let vector = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    let account = vector.try_borrow()?;
    let identity = account
        .get(IDENTITY..)
        .ok_or(ProgramError::InvalidAccountData)?;
    let entry = Entry::parse(data, identity.len()).ok_or(ProgramError::InvalidInstructionData)?;
    check(identity, &entry)
}
