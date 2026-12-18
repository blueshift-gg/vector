//! The contract between the Vector program and a verifier program.
//!
//! A vector account names a verifier: the program that checks the signatures
//! of its scheme. Vector checks no signature itself, and a verifier knows
//! nothing of transactions or nonces.
//!
//! ```text
//! account:  header (112 bytes: the verifier's address, state_len) || identity
//!           state: the first state_len bytes of the identity
//! Verify:   data: the signature, for an account whose state_len is 0
//!                 next state: length (u16 LE) || bytes, then the signature,
//!                 for another
//!           accounts: vector, digest, then any the verifier reads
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
//! first. Vector reads only those two: a verifier may take more after them,
//! and the digest covers them.
//!
//! The digest covers the whole transaction, as the instructions sysvar holds
//! it, but two parts of each `Verify` (see [`digest_parts`]), which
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
//! The state is what a key changes as it signs (Winternitz: the hash of the
//! next key; XMSS: the lowest leaf): the start of the identity, `state_len`
//! bytes, which `Initialize` sets and the verifier checks (see [`state`]). 0
//! for a key that never changes, whose `Verify` carries the signature alone.
//! Another's `Verify` carries its next state, at most `state_len` bytes, which
//! the verifier checks and Vector's `Advance` writes over the account's (see
//! [`split_verify`]). The digest covers it. The rest of the identity (a
//! recovery key, say) only `Migrate` changes.
//!
//! Check the length of everything. `Initialize` stores any key as given, so
//! the verifier is what refuses a malformed one.
//!
//! `Expand` is how an identity becomes more than the key it was created with.
//! Vector's `Initialize` creates the account holding the key. It then calls
//! the verifier with the account, read-only, and appends the return data (at
//! most [`EXPAND_LEN`] bytes a call), until the verifier returns nothing: the
//! identity is then complete. The account's length tells the verifier how far
//! along it is. Every `Expand` refuses an account whose `state_len` is not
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

/// Where a vector account holds the length of its state (u16 LE). The state
/// is the start of the identity, that many bytes: what a key changes as it
/// signs. Its length is fixed, 0 for a key that never changes. See [`state`].
pub const STATE_LEN: usize = 108;

/// `bytes`, which start with a state behind its length (u16 LE), in two: the
/// state and what follows it.
pub fn split_state(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_first_chunk()?;
    rest.split_at_checked(u16::from_le_bytes(*len).into())
}

/// The state of the vector account holding `account`: the start of its
/// identity, as long as the account's `state_len`.
pub fn state(account: &[u8]) -> Option<&[u8]> {
    let state_len = u16::from_le_bytes(*account.get(STATE_LEN..)?.first_chunk()?);
    account.get(IDENTITY..)?.get(..state_len.into())
}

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

/// A `Verify`'s data, in two: the next state and the signature. For a vector
/// account with no state, a key that never changes, the data is the
/// signature alone and the next state is empty. For another, the data starts
/// with the next state, as the account holds its own: its length (u16 LE),
/// then its bytes (see [`split_state`]).
pub fn split_verify(data: &[u8], state_len: u16) -> Option<(&[u8], &[u8])> {
    if state_len == 0 {
        return Some((&[], data));
    }
    split_state(data)
}

/// The parts of the instructions sysvar `sysvar` that the digest covers, for
/// the consecutive `Verify`s in `verifies`: all of it but the digest's address
/// in each, which is the digest itself, and its signature, which is made over
/// it (see [`split_verify`]). Where the signature starts depends on the
/// signer's `state_len`, one in `state_lens` for each `Verify`.
/// Writes them to `parts`, and returns how many: `1 + 3 * verifies.len()`.
/// Vector's `Advance` hashes them, and so does a client that signs.
pub fn digest_parts<'a>(
    sysvar: &'a [u8],
    verifies: core::ops::Range<usize>,
    state_lens: &[u16],
    parts: &mut [&'a [u8]],
) -> Option<usize> {
    /// The digest's address: after the number of accounts, the vector (its
    /// flags and address), and the digest's flags.
    const DIGEST: usize = 2 + 1 + 32 + 1;
    let mut from = 0;
    let count = verifies.len();
    if state_lens.len() != count {
        return None;
    }
    for ((index, verify), &state_len) in verifies.enumerate().zip(state_lens) {
        if verify >= u16_at(sysvar, 0)? {
            return None;
        }
        let start = u16_at(sysvar, 2 + 2 * verify)?;
        let instruction = sysvar.get(start..)?;
        // Its data starts after its accounts, its program and the data's
        // length, and its signature after the next state, if it has one.
        let data = 2 + 33 * u16_at(instruction, 0)? + 32 + 2;
        let instruction = instruction.get(..data + u16_at(instruction, data - 2)?)?;
        let signature = match state_len {
            0 => data,
            _ => data + 2 + u16_at(instruction, data)?,
        };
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
    /// The next state, which the `Advance` writes over the account's, if the
    /// verifier accepts it. The digest covers it. Empty for a key that never
    /// changes.
    pub state: &'a [u8],
    /// The rest of the `Verify`'s data.
    pub signature: &'a [u8],
}

/// The body of a verifier's entrypoint: `check` the identity of the vector
/// account against the [`Entry`] that `data` and the accounts make.
///
/// Accounts: the vector account, then the digest, whose address is what the
/// key signed. Any after those are not read here, and the digest covers
/// them.
///
/// The vector account is Vector's and names `program_id` as its verifier, or
/// this fails: so the identity is that of the one vector account of this
/// verifier and that identity. The digest is not checked here: a `Verify` is
/// worth something only to the `Advance` after it, which checks it against
/// its own.
///
/// It fails unless the account's `state_len` is `state_len`, the
/// scheme's: so no account of this verifier takes a state of another
/// length (see [`STATE_LEN`]), and the data splits as [`split_verify`]
/// splits it for `Advance`.
///
/// With the vector account alone this is an `Expand`, and it returns nothing:
/// the identity is the key the account was created with.
pub fn verify(
    program_id: &Address,
    state_len: u16,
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
    // Every account of this verifier holds the scheme's `state_len`: so
    // it reads the next state as Vector's `Advance` does.
    if account.get(STATE_LEN..STATE_LEN + 2) != Some(&state_len.to_le_bytes()) {
        return Err(ProgramError::InvalidAccountData);
    }
    let [digest, ..] = rest else {
        return Ok(());
    };
    let identity = account
        .get(IDENTITY..)
        .ok_or(ProgramError::InvalidAccountData)?;
    let (state, signature) =
        split_verify(data, state_len).ok_or(ProgramError::InvalidInstructionData)?;
    let entry = Entry {
        digest: digest.address().as_array(),
        state,
        signature,
    };
    check(identity, entry)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use super::*;

    /// An instruction: its accounts (flags and address), its program and its
    /// data.
    type Instruction<'a> = (&'a [(u8, [u8; 32])], [u8; 32], &'a [u8]);

    /// The instructions sysvar of `instructions`, with `current` running.
    fn sysvar(instructions: &[Instruction], current: u16) -> Vec<u8> {
        let mut bodies = Vec::new();
        let mut starts = Vec::new();
        let header = 2 + 2 * instructions.len();
        for (accounts, program, data) in instructions {
            starts.push((header + bodies.len()) as u16);
            bodies.extend((accounts.len() as u16).to_le_bytes());
            for (flags, address) in *accounts {
                bodies.push(*flags);
                bodies.extend(address);
            }
            bodies.extend(program);
            bodies.extend((data.len() as u16).to_le_bytes());
            bodies.extend(*data);
        }
        let mut sysvar = Vec::from((instructions.len() as u16).to_le_bytes());
        for start in starts {
            sysvar.extend(start.to_le_bytes());
        }
        sysvar.extend(bodies);
        sysvar.extend(current.to_le_bytes());
        sysvar
    }

    /// What the digest covers of `sysvar`, for the `Verify`s in `verifies`.
    fn covered(
        sysvar: &[u8],
        verifies: core::ops::Range<usize>,
        state_lens: &[u16],
    ) -> Option<Vec<u8>> {
        let mut parts = [&[][..]; 7];
        let len = digest_parts(sysvar, verifies, state_lens, &mut parts)?;
        Some(parts[..len].concat())
    }

    const VECTOR: [u8; 32] = [1; 32];
    const DIGEST: [u8; 32] = [2; 32];
    const VERIFIER: [u8; 32] = [3; 32];
    const OTHER: [u8; 32] = [4; 32];

    /// A vector account: a header of zeros but `state_len`, then `identity`.
    fn account(state_len: u16, identity: &[u8]) -> Vec<u8> {
        let mut account = std::vec![0; IDENTITY];
        account[STATE_LEN..STATE_LEN + 2].copy_from_slice(&state_len.to_le_bytes());
        account.extend(identity);
        account
    }

    #[test]
    fn the_state_is_the_first_state_len_bytes_of_the_identity() {
        let identity = [1, 2, 3, 4, 5, 6];
        assert_eq!(state(&account(4, &identity)), Some(&[1, 2, 3, 4][..]));
        assert_eq!(
            split_state(&[4, 0, 1, 2, 3, 4, 5, 6]),
            Some((&[1, 2, 3, 4][..], &[5, 6][..]))
        );
        // A key that never changes has an empty state.
        assert_eq!(state(&account(0, &identity)), Some(&[][..]));
        // A state longer than the identity is none.
        assert_eq!(state(&account(7, &identity)), None);
    }

    #[test]
    fn a_stateless_verify_is_the_signature_alone() {
        // Bytes that would read as a length of 2 are the signature's.
        assert_eq!(
            split_verify(&[2, 0, 7, 7, 9], 0),
            Some((&[][..], &[2, 0, 7, 7, 9][..]))
        );
        assert_eq!(split_verify(&[], 0), Some((&[][..], &[][..])));
    }

    #[test]
    fn a_stateful_verify_is_its_next_state_behind_its_length_then_the_signature() {
        assert_eq!(
            split_verify(&[2, 0, 7, 7, 9], 4),
            Some((&[7, 7][..], &[9][..]))
        );
        assert_eq!(split_verify(&[0, 0, 9], 4), Some((&[][..], &[9][..])));
        // A length past the data, or no length at all.
        assert_eq!(split_verify(&[9, 0, 1], 4), None);
        assert_eq!(split_verify(&[1], 4), None);
    }

    #[test]
    fn the_digest_covers_a_stateless_verify_but_its_address_and_all_its_data() {
        let signature = [9; 5];
        let accounts = [(0, VECTOR), (0, DIGEST)];
        let sysvar = sysvar(&[(&accounts, VERIFIER, &signature), (&[], OTHER, &[])], 1);
        // Two instructions: the header is their count and two starts.
        let digest = 6 + 2 + 33 + 1;
        let data_len = 6 + 2 + 66 + 32;
        let signature = data_len + 2;
        let expected = [
            &sysvar[..digest],
            &sysvar[digest + 32..signature],
            &sysvar[signature + 5..],
        ]
        .concat();
        // The data's length is covered, the signature is not.
        assert_eq!(&sysvar[data_len..signature], &5u16.to_le_bytes());
        assert_eq!(covered(&sysvar, 0..1, &[0]), Some(expected));
    }

    #[test]
    fn the_digest_covers_a_stateful_verify_but_its_address_and_the_signature() {
        let data = [2, 0, 7, 7, 9, 9, 9];
        let accounts = [(0, VECTOR), (0, DIGEST)];
        let sysvar = sysvar(&[(&accounts, VERIFIER, &data)], 0);
        let signature = 4 + 2 + 66 + 32 + 2 + 4;
        let expected = [
            &sysvar[..4 + 2 + 33 + 1],
            &sysvar[4 + 2 + 33 + 1 + 32..signature],
            &sysvar[signature + 3..],
        ]
        .concat();
        assert_eq!(covered(&sysvar, 0..1, &[4]), Some(expected));
        // The same bytes, read as a stateless key's, leave out all the data.
        assert_ne!(covered(&sysvar, 0..1, &[0]), covered(&sysvar, 0..1, &[4]));
    }

    #[test]
    fn the_digest_covers_accounts_after_the_digest() {
        let signature = [9; 5];
        let two = [(0, VECTOR), (0, DIGEST)];
        let three = [(0, VECTOR), (0, DIGEST), (0, OTHER)];
        let with_two = covered(&sysvar(&[(&two, VERIFIER, &signature)], 0), 0..1, &[0]);
        let with_three = covered(&sysvar(&[(&three, VERIFIER, &signature)], 0), 0..1, &[0]);
        assert!(with_two.is_some() && with_three.is_some());
        assert_ne!(with_two, with_three);
    }

    #[test]
    fn digest_parts_takes_one_state_len_per_verify() {
        let accounts = [(0, VECTOR), (0, DIGEST)];
        let sysvar = sysvar(
            &[(&accounts, VERIFIER, &[9]), (&accounts, VERIFIER, &[9])],
            0,
        );
        assert!(covered(&sysvar, 0..2, &[0, 0]).is_some());
        assert_eq!(covered(&sysvar, 0..2, &[0]), None);
        assert_eq!(covered(&sysvar, 0..1, &[0, 0]), None);
    }
}
