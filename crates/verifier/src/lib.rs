//! The contract between the Vector program and a verifier program.
//!
//! A vector account names a verifier: the program that checks its signing
//! scheme. Vector checks no signature itself.
//!
//! ```text
//! account:  nonce (32) || the rest of the header (112 in all) || identity
//! Verify:   0, or 1 || next_key || signature
//!           accounts: vector, message, and the nonce account signed over
//! ```
//!
//! `Verify` is the verifier's instruction. The address of its second
//! account is the message: the hash of the transaction, which every signer
//! of it shares. The verifier makes the [`digest`] of the message for this
//! account, and fails unless `signature` is the identity's over [`signed`]
//! of it, and the identity may become `next_key`. It writes nothing.
//!
//! `Advance` checks the rest: that the instructions right before it are the
//! `Verify`s of its signers, each of its account's verifier and on its
//! account, and that the message is the one this transaction makes. Both
//! land or neither does.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, ProgramResult};
use solana_nostd_sha256::hashv;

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

/// What one signer signs, behind [`SIGNED_PREFIX`]: the transaction's
/// `message`, its account's `nonce` and `address`, and its next key if the
/// key changes. `Advance` stores it as the account's next nonce.
pub fn digest(
    message: &[u8; 32],
    nonce: &[u8; 32],
    address: &[u8; 32],
    next_key: Option<&[u8]>,
) -> [u8; 32] {
    hashv(&[message, nonce, address, next_key.unwrap_or_default()])
}

/// The nonce a signer signs over a nonce account: both nonces, so moving
/// the vector's own cancels what is signed over any of its nonce accounts.
pub fn signed_nonce(nonce_account_nonce: &[u8; 32], vector_nonce: &[u8; 32]) -> [u8; 32] {
    hashv(&[nonce_account_nonce, vector_nonce])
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

/// Read the data of a `Verify` for an identity of `identity_len` bytes: the
/// next key, if any, and the signature.
pub fn parse(data: &[u8], identity_len: usize) -> Option<(Option<&[u8]>, &[u8])> {
    match data.split_first()? {
        (0, signature) => Some((None, signature)),
        (1, rest) => {
            let (next_key, signature) = rest.split_at_checked(identity_len)?;
            Some((Some(next_key), signature))
        }
        _ => None,
    }
}

/// A verifier's `Verify`: `check` the identity of the vector account
/// against the [`Entry`] that `data` and the accounts make.
///
/// Accounts:
///
/// 1. vector
/// 2. message: its address is the hash of the transaction
/// 3. nonce account, when the signature is over one
///
/// Any accounts will do: what a `Verify` says is only worth something to
/// the `Advance` after it, which checks each of them against its own.
pub fn verify(
    accounts: &[AccountView],
    data: &[u8],
    check: impl FnOnce(&[u8], &Entry) -> ProgramResult,
) -> ProgramResult {
    let [vector, message, nonce_account @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let account = vector.try_borrow()?;
    let (nonce, identity) = account
        .first_chunk()
        .zip(account.get(IDENTITY..))
        .ok_or(ProgramError::InvalidAccountData)?;
    let (next_key, signature) =
        parse(data, identity.len()).ok_or(ProgramError::InvalidInstructionData)?;

    let nonce = match nonce_account.first() {
        Some(nonce_account) => {
            let nonce_account = nonce_account.try_borrow()?;
            let of_account = nonce_account
                .first_chunk()
                .ok_or(ProgramError::InvalidAccountData)?;
            signed_nonce(of_account, nonce)
        }
        None => *nonce,
    };
    let digest = digest(
        message.address().as_array(),
        &nonce,
        vector.address().as_array(),
        next_key,
    );
    check(
        identity,
        &Entry {
            digest: &digest,
            next_key,
            signature,
        },
    )
}
