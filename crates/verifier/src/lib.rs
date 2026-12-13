//! The contract between the Vector program and a verifier program.
//!
//! A vector account names a verifier: the program that checks the signatures
//! of its scheme. Vector checks no signature itself, and a verifier knows
//! nothing of transactions or nonces.
//!
//! ```text
//! account:  header (112 bytes, the verifier's address in it) || identity
//! Verify:   data: 0 || signature, or 1 || next_key || signature
//!           accounts: vector, message
//! Expand:   data: none
//!           accounts: vector
//! ```
//!
//! `Verify` is the verifier's instruction. The address of its second account
//! is the message: 32 bytes that every signer of a transaction signs. It
//! fails unless `signature` is the identity's over [`signed`] of the message.
//! It writes nothing. It has no other account: no signature would cover
//! one, so Vector's `Advance` refuses a `Verify` with more.
//!
//! Check the length of everything. `Initialize` stores any key as given, so
//! the verifier is what refuses a malformed one. Refuse a next key, unless
//! the scheme's keys rotate.
//!
//! A `Verify` means something only to Vector's `Advance` right after it,
//! which checks that the message is this transaction at the signers' nonces,
//! and then stores `next_key`, if there is one, as the identity. The
//! `Verify`s and the `Advance` all succeed, or the transaction fails.
//!
//! `Expand` is how an identity becomes more than the key it was created with.
//! Vector's `Initialize` creates the account holding the key. It then calls
//! the verifier with the account, read-only, and appends the return data (at
//! most [`EXPAND_LEN`] bytes a call), until the verifier returns nothing: the
//! identity is then complete. The account's length tells the verifier how far
//! along it is. Most verifiers add nothing, which [`verify`] answers for
//! them. One whose verification needs the key expanded (ML-DSA-44's) returns
//! the expansion a piece at a time, each computed from the key in the
//! account. It tells the two apart with [`key_and_added`], and checks the
//! key's length: Vector stores whatever key it is given, so one could be the
//! key and then bytes of someone's choosing, which would read as an expansion
//! already under way.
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

/// Where a vector account holds the length of its key (u16 LE).
pub const KEY_LEN: usize = 106;

/// The identity in the vector account holding `account`, in two: the key as
/// Vector was given it, and what `Expand` has returned for it so far.
pub fn key_and_added(account: &[u8]) -> Option<(&[u8], &[u8])> {
    let key_len = u16::from_le_bytes(*account.get(KEY_LEN..)?.first_chunk()?);
    account.get(IDENTITY..)?.split_at_checked(key_len.into())
}

/// The most an `Expand` returns: all the return data the runtime carries.
pub const EXPAND_LEN: usize = pinocchio::cpi::MAX_RETURN_DATA;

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

/// The body of a verifier's entrypoint: `check` the identity of the vector
/// account against the [`Entry`] that `data` and the message make.
///
/// Accounts:
///
/// 1. vector
/// 2. message: its address is what the key signed
///
/// Neither account is checked here. A `Verify` is worth something only to
/// the `Advance` after it, which checks both against its own.
///
/// With the vector account alone this is an `Expand`, and it returns nothing:
/// the identity is the key the account was created with.
pub fn verify(
    accounts: &[AccountView],
    data: &[u8],
    check: impl FnOnce(&[u8], &Entry) -> ProgramResult,
) -> ProgramResult {
    let (vector, message) = match accounts {
        [_vector] => return Ok(()),
        [vector, message] => (vector, message),
        [] => return Err(ProgramError::NotEnoughAccountKeys),
        // No signature covers a third account: it is not the verifier's to read.
        _ => return Err(ProgramError::InvalidArgument),
    };
    let account = vector.try_borrow()?;
    let identity = account
        .get(IDENTITY..)
        .ok_or(ProgramError::InvalidAccountData)?;
    let entry = Entry::parse(message.address().as_array(), data, identity.len())
        .ok_or(ProgramError::InvalidInstructionData)?;
    check(identity, &entry)
}
