//! The contract between the Vector program and a verifier program.
//!
//! A vector account names a verifier: the program that checks the signatures
//! of its scheme. Vector checks no signature itself, and a verifier knows
//! nothing of transactions or nonces.
//!
//! ```text
//! account:  header (112 bytes, the verifier's address in it) || identity
//! Verify:   data: 0 || signature, or 1 || next_key || signature
//!           accounts: vector, digest, then any the verifier reads
//! Expand:   data: none
//!           accounts: vector
//! ```
//!
//! `Verify` is the verifier's instruction. The address of its second account
//! is the digest: 32 bytes that every signer of a transaction signs. It fails
//! unless `signature` is the identity's over [`signed`] of the digest. It
//! writes nothing.
//!
//! The digest covers all of a `Verify` but what cannot be in it (see
//! [`signed_parts`]): its own address, which is the digest, and the
//! signature, which is made over the digest. Where the signature starts is
//! Vector's to say, the same for every verifier: after the first byte, and
//! a next key as long as the identity if that byte is 1. The data's length
//! is signed, so the signature's is too. Any account after the digest is
//! signed with the rest: which ones a verifier needs, and what each must be,
//! is the verifier's to check.
//!
//! Check the length of everything. `Initialize` stores any key as given, so
//! the verifier is what refuses a malformed one. Refuse a next key, unless
//! the scheme's keys rotate.
//!
//! A `Verify` means something only to Vector's `Advance` right after it,
//! which checks that the digest is this transaction at the signers' nonces,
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
/// digest, never the digest alone, so a signature made for some other
/// purpose over 32 bytes (a login challenge, say) is not an authorization.
pub const SIGNED_PREFIX: &[u8; 7] = b"vector:";

/// Length of [`signed`]: the prefix, then the digest.
pub const SIGNED_LEN: usize = SIGNED_PREFIX.len() + 32;

/// What a key signs for `digest`: `"vector:" || digest`. A scheme that
/// signs a fixed 32 bytes signs its SHA-256.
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

/// The parts of a `Verify` that the digest covers, from the instruction as
/// the instructions sysvar holds it: all of it but the digest's address, which
/// is the digest itself, and the last `signature_len` bytes, the signature,
/// which is made over it (see [`Entry::parse`]).
pub fn signed_parts(verify: &[u8], signature_len: usize) -> Option<[&[u8]; 2]> {
    /// The digest's address: after the number of accounts (u16), the vector
    /// (its flags and address), and the digest's flags.
    const DIGEST: usize = 2 + 1 + 32 + 1;
    let signature = verify.len().checked_sub(signature_len)?;
    Some([verify.get(..DIGEST)?, verify.get(DIGEST + 32..signature)?])
}

/// One signer's part of an advance, as its verifier checks it.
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
    /// Read the data of a `Verify` on `digest`, for an identity of
    /// `identity_len` bytes.
    pub fn parse(digest: &'a [u8; 32], data: &'a [u8], identity_len: usize) -> Option<Self> {
        let (next_key, signature) = match data.split_first()? {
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

/// The body of a verifier's entrypoint: `check` the identity of the vector
/// account against the [`Entry`] that `data` and the digest make.
///
/// Accounts:
///
/// 1. vector
/// 2. digest: its address is what the key signed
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
    let (vector, digest) = match accounts {
        [_vector] => return Ok(()),
        [vector, digest, ..] => (vector, digest),
        [] => return Err(ProgramError::NotEnoughAccountKeys),
    };
    let account = vector.try_borrow()?;
    let identity = account
        .get(IDENTITY..)
        .ok_or(ProgramError::InvalidAccountData)?;
    let entry = Entry::parse(digest.address().as_array(), data, identity.len())
        .ok_or(ProgramError::InvalidInstructionData)?;
    check(identity, &entry)
}
