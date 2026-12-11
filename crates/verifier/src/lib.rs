//! The contract between the Vector program and a verifier program.
//!
//! A vector account names a verifier: the program that checks its signing
//! scheme. Vector checks no signature itself, and a verifier knows nothing
//! of transactions or nonces.
//!
//! ```text
//! account:  header (112, the verifier in it) || identity
//! Verify:   0, or 1 || next_key || signature
//!           accounts: vector, message, then whatever the verifier reads
//! ```
//!
//! `Verify` is the verifier's instruction. The address of its second
//! account is the message: 32 bytes that every signer of a transaction
//! signs. It fails unless `signature` is the identity's over [`signed`] of
//! the message, and the identity may become `next_key`. It writes nothing.
//!
//! `Advance` gives that meaning: it checks that the instructions right
//! before it are the `Verify`s of its signers, each of its account's
//! verifier and on its account, and that the message they name is the one
//! this transaction, the signers' nonces and their next keys make. Both
//! land or neither does.
//!
//! Any further account of a `Verify` is the verifier's own business: no
//! signature covers it, and Vector ignores it.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, ProgramResult};

/// What every signature starts with. A key signs `vector:` and then the
/// message, never the message alone, so a signature made for some other
/// purpose over 32 bytes (a login challenge, say) is not an authorization.
pub const SIGNED_PREFIX: &[u8; 7] = b"vector:";

/// Length of [`signed`]: the prefix, then the message.
pub const SIGNED_LEN: usize = SIGNED_PREFIX.len() + 32;

/// What a key signs for `message`: `"vector:" || message`. A scheme that
/// signs a fixed 32 bytes signs its SHA-256.
pub fn signed(message: &[u8; 32]) -> [u8; SIGNED_LEN] {
    let mut signed = [0; SIGNED_LEN];
    signed[..SIGNED_PREFIX.len()].copy_from_slice(SIGNED_PREFIX);
    signed[SIGNED_PREFIX.len()..].copy_from_slice(message);
    signed
}

/// Where the identity starts in a vector account, after its header. A
/// multiple of 8, as account data is aligned, so a verifier may read the
/// identity in place.
pub const IDENTITY: usize = 112;

/// One signer's part of an advance, as its verifier checks it.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// What the signature is over, behind [`SIGNED_PREFIX`].
    pub message: &'a [u8; 32],
    /// What the identity becomes, as long as the identity; `None` for one
    /// that stays. The message covers it.
    pub next_key: Option<&'a [u8]>,
    pub signature: &'a [u8],
}

impl<'a> Entry<'a> {
    /// Read the data of a `Verify` on `message`, for an identity of
    /// `identity_len` bytes.
    pub fn parse(message: &'a [u8; 32], data: &'a [u8], identity_len: usize) -> Option<Self> {
        let (next_key, signature) = match data.split_first()? {
            (0, signature) => (None, signature),
            (1, rest) => {
                let (next_key, signature) = rest.split_at_checked(identity_len)?;
                (Some(next_key), signature)
            }
            _ => return None,
        };
        Some(Self {
            message,
            next_key,
            signature,
        })
    }
}

/// A verifier's `Verify`: `check` the identity of the vector account
/// against the [`Entry`] that `data` and the message make.
///
/// Accounts:
///
/// 1. vector
/// 2. message: its address is what the key signed
///
/// Any accounts will do: what a `Verify` says is only worth something to
/// the `Advance` after it, which checks both against its own.
pub fn verify(
    accounts: &[AccountView],
    data: &[u8],
    check: impl FnOnce(&[u8], &Entry) -> ProgramResult,
) -> ProgramResult {
    let [vector, message, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let account = vector.try_borrow()?;
    let identity = account
        .get(IDENTITY..)
        .ok_or(ProgramError::InvalidAccountData)?;
    let entry = Entry::parse(message.address().as_array(), data, identity.len())
        .ok_or(ProgramError::InvalidInstructionData)?;
    check(identity, &entry)
}
