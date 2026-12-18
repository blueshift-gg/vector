//! The contract between the Vector program and a verifier program.
//!
//! A vector account names a verifier: the program that checks the signatures
//! of its scheme. Vector checks no signature itself, and a verifier knows
//! nothing of transactions or nonces.
//!
//! ```text
//! account:  header (112 bytes: the verifier's address, mutable_len) || identity
//! Verify:   data: update length (u16 LE) || update || the signature
//!           accounts: vector, digest
//! Expand:   data: none
//!           accounts: vector
//! ```
//!
//! `Verify` is the verifier's instruction. The address of its second account
//! is the digest: 32 bytes that every signer of a transaction signs. It fails
//! unless the data is a signature of the identity over [`signed`] of the
//! digest. A `Verify` means something only to Vector's `Advance` right after
//! it, which checks its program, its vector account, and that the digest is
//! this transaction at the signers' nonces. The `Verify`s and the `Advance`
//! all succeed, or the transaction fails. So every instruction of a verifier
//! that succeeds with a vector account first and a second account after it
//! must check a signature: any other instruction takes no vector account
//! first.
//!
//! The digest covers the whole transaction, as the instructions sysvar holds
//! it, but two parts of each `Verify` (see [`transaction_parts`]), which
//! cannot be in it: its own address, which is the digest, and the signature,
//! which is made over the digest. The data's length is covered, so a
//! signature cannot be padded or cut. Whoever relays a transaction can swap
//! the signature for other bytes of the same length: so a verifier reads from
//! it only what it binds itself, to the signature it checks or to the
//! identity.
//!
//! A verifier writes nothing: a `Verify` sent without its `Advance`, with a
//! signature copied from a broadcast transaction, changes nothing.
//!
//! The update is the state a key changes as it signs: Vector's `Advance`
//! writes it over the start of the identity, after the verifier has checked
//! it (Winternitz: the hash of the next key; XMSS: the next leaf). The digest
//! covers it. An account holds at most `mutable_len` bytes of it, which
//! `Initialize` and `Migrate` set and the verifier's `Expand` checks: 0 for a
//! key that never changes, so `Advance` refuses any update. The rest of the
//! identity (a recovery key, say) only `Migrate` changes.
//!
//! Check the length of everything. `Initialize` stores any key as given, so
//! the verifier is what refuses a malformed one.
//!
//! `Expand` is how an identity becomes more than the key it was created with.
//! Vector's `Initialize` creates the account holding the key. It then calls
//! the verifier with the account, read-only, and appends the return data (at
//! most [`EXPAND_LEN`] bytes a call), until the verifier returns nothing: the
//! identity is then complete. The account's length tells the verifier how far
//! along it is. Every `Expand` refuses an account whose `mutable_len` is not
//! its scheme's, which [`verify`] checks. Most verifiers add nothing, which
//! [`verify`] answers for them. One whose verification needs the key expanded (ML-DSA-44's) returns
//! the expansion a piece at a time, each computed from the key in the
//! account. It tells the two apart with [`key_and_added`], and checks the
//! key's length: Vector stores whatever key it is given, so one could be the
//! key and then bytes of someone's choosing, which would read as an expansion
//! already under way.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;

// The Vector program.
declare_id!("vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV");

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

/// Where a vector account holds the address of its verifier.
pub const VERIFIER: usize = 64;

/// Where a vector account holds `mutable_len` (u16 LE): the most bytes of
/// the identity, from its start, that an update writes.
pub const MUTABLE_LEN: usize = 108;

/// The identity in the vector account holding `account`, in two: the key as
/// Vector was given it, and what `Expand` has returned for it so far.
pub fn key_and_added(account: &[u8]) -> Option<(&[u8], &[u8])> {
    let key_len = u16::from_le_bytes(*account.get(KEY_LEN..)?.first_chunk()?);
    account.get(IDENTITY..)?.split_at_checked(key_len.into())
}

/// The most an `Expand` returns: all the return data the runtime carries.
pub const EXPAND_LEN: usize = pinocchio::cpi::MAX_RETURN_DATA;

// The instructions sysvar is the number of instructions and where each
// starts (u16 LE each), the instructions, then the index of the running one
// (u16 LE). An instruction is the number of its accounts (u16 LE), the flags
// (u8) and address of each, the program, the length of the data (u16 LE)
// and the data.

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?).into())
}

/// A `Verify`'s data, in two: the update, behind its length (u16 LE), and the
/// signature.
pub fn split_update(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = data.split_first_chunk()?;
    rest.split_at_checked(u16::from_le_bytes(*len).into())
}

/// The parts of the instructions sysvar `sysvar` that the digest covers, for
/// the consecutive `Verify`s in `verifies`: all of it but the digest's address
/// in each, which is the digest itself, and its signature, which is made over
/// it (see [`split_update`]).
/// Writes them to `parts`, and returns how many: `1 + 3 * verifies.len()`.
/// Vector's `Advance` hashes them, and so does a client that signs.
pub fn transaction_parts<'a>(
    sysvar: &'a [u8],
    verifies: core::ops::Range<usize>,
    parts: &mut [&'a [u8]],
) -> Option<usize> {
    /// The digest's address: after the number of accounts, the vector (its
    /// flags and address), and the digest's flags.
    const DIGEST: usize = 2 + 1 + 32 + 1;
    let mut from = 0;
    let count = verifies.len();
    for (index, verify) in verifies.enumerate() {
        if verify >= u16_at(sysvar, 0)? {
            return None;
        }
        let start = u16_at(sysvar, 2 + 2 * verify)?;
        let instruction = sysvar.get(start..)?;
        // Its data starts after its accounts, its program and the data's
        // length, and its signature after the update.
        let data = 2 + 33 * u16_at(instruction, 0)? + 32 + 2;
        let instruction = instruction.get(..data + u16_at(instruction, data - 2)?)?;
        let signature = data + 2 + u16_at(instruction, data)?;
        let [gap, head, tail] = parts.get_mut(3 * index..3 * index + 3)? else {
            return None;
        };
        *gap = sysvar.get(from..start)?;
        *head = instruction.get(..DIGEST)?;
        *tail = instruction.get(DIGEST + 32..signature)?;
        from = start + instruction.len();
    }
    *parts.get_mut(3 * count)? = sysvar.get(from..)?;
    Some(1 + 3 * count)
}

/// One signer's part of an advance, as its verifier checks it.
#[derive(Debug)]
pub struct Entry<'a> {
    /// What the signature is over, behind [`SIGNED_PREFIX`].
    pub digest: &'a [u8; 32],
    /// What the `Advance` writes over the start of the identity, if the
    /// verifier accepts it. The digest covers it.
    pub update: &'a [u8],
    /// The rest of the `Verify`'s data.
    pub signature: &'a [u8],
}

/// The body of a verifier's entrypoint: `check` the identity of the vector
/// account against the [`Entry`] that `data` and the accounts make.
///
/// Accounts: the vector account, then the digest, whose address is what the
/// key signed. Any more is refused.
///
/// The vector account is Vector's and names `program_id` as its verifier, or
/// this fails: so the identity is that of the one vector account of this
/// verifier and that identity. The digest is not checked here: a `Verify` is
/// worth something only to the `Advance` after it, which checks it against
/// its own.
///
/// With the vector account alone this is an `Expand`, and it returns nothing:
/// the identity is the key the account was created with. It fails unless the
/// account's `mutable_len` is `mutable_len`, the scheme's: so no account of
/// this verifier takes an update of another length (see [`MUTABLE_LEN`]).
pub fn verify(
    program_id: &Address,
    mutable_len: u16,
    accounts: &[AccountView],
    data: &[u8],
    check: impl FnOnce(&[u8], Entry) -> ProgramResult,
) -> ProgramResult {
    let [vector, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !vector.owned_by(&ID) {
        return Err(ProgramError::IllegalOwner);
    }
    let account = vector.try_borrow()?;
    if account.get(VERIFIER..VERIFIER + 32) != Some(program_id.as_ref()) {
        return Err(ProgramError::InvalidAccountData);
    }
    match rest {
        [] if account.get(MUTABLE_LEN..MUTABLE_LEN + 2) == Some(&mutable_len.to_le_bytes()) => {
            Ok(())
        }
        [] => Err(ProgramError::InvalidAccountData),
        [digest] => {
            let identity = account
                .get(IDENTITY..)
                .ok_or(ProgramError::InvalidAccountData)?;
            let (update, signature) =
                split_update(data).ok_or(ProgramError::InvalidInstructionData)?;
            let entry = Entry {
                digest: digest.address().as_array(),
                update,
                signature,
            };
            check(identity, entry)
        }
        _ => Err(ProgramError::InvalidArgument),
    }
}
