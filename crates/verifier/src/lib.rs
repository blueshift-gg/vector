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
//!                 for another: updates (u8), then each one's
//!                 offset (u16 LE) || length (u16 LE) || bytes,
//!                 then the signature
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
//! The state is what a key changes as it signs (XMSS: the lowest leaf that
//! may sign): the start of the identity, `state_len` bytes, which `Initialize`
//! sets and the verifier checks (see [`state`]). 0 for a key that never
//! changes, whose `Verify` carries the signature alone. Another's `Verify`
//! carries updates of it, any number: each an offset in the state and the
//! bytes there, within `state_len`, in order and none over another (see
//! [`split_verify`]). The verifier checks the state they make
//! ([`Updates::apply`]), and Vector's `Advance` writes them over the
//! account's. The digest covers them. The rest of the identity (a recovery
//! key, say) only `Migrate` changes.
//!
//! Check the length of everything. `Initialize` stores any key as given, so
//! the verifier is what refuses a malformed one: at `Verify`, or at `Expand`
//! for a key it expands. [`verify`] answers `Expand` without reading the key,
//! so a malformed one strands only the account created with it.
//!
//! A verifier's own errors start at [`CUSTOM_ERRORS`]: one its `Expand`
//! returns reaches clients as an error of Vector's `Initialize`, whose own
//! codes are below it, so the code alone says which program refused.
//!
//! `Expand` is how an identity becomes more than the key it was created with.
//! Vector's `Initialize` creates the account holding the key. It then calls
//! the verifier with the account, read-only, and appends the return data
//! ([`EXPAND_LEN`] bytes a call), until an answer is shorter: nothing, or
//! fewer bytes. The identity is then complete. The account's length tells the
//! verifier how far along it is. Every `Expand` refuses an account whose
//! `state_len` is not its scheme's, which [`verify`] checks. Most verifiers
//! add nothing, which [`verify`] answers for them. One whose verification
//! needs the key expanded (ML-DSA-44's) returns the expansion a piece at a
//! time, each computed from the key in the account. It tells the two apart
//! with [`key_and_added`], and checks the key's length: Vector stores whatever
//! key it is given, so one could be the key and then bytes of someone's
//! choosing, which would read as an expansion already under way.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;

// The Vector program.
declare_id!("vector6ET6FCE7SuVSX4sySruk7LmVKbgrHKfGZMeny");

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

/// The first code of a verifier's own errors (`ProgramError::Custom`): Vector's
/// are below it.
pub const CUSTOM_ERRORS: u32 = 0x100;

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
/// Every answer but the last is this long: clients plan the `Initialize`
/// calls an identity takes by it.
pub const EXPAND_LEN: usize = pinocchio::cpi::MAX_RETURN_DATA;

// The instructions sysvar is the number of instructions and where each
// starts (u16 LE each), the instructions, then the index of the running one
// (u16 LE). An instruction is the number of its accounts (u16 LE), the flags
// (u8) and address of each, the program, the length of the data (u16 LE)
// and the data.

fn u16_at(bytes: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?).into())
}

/// One update of a state: `bytes` over the state from `offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Update<'a> {
    pub offset: u16,
    pub bytes: &'a [u8],
}

/// The updates a `Verify` carries, as [`split_verify`] read them: each within
/// the state, in order of their offsets, and none over another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Updates<'a> {
    count: u8,
    /// Each update: its offset (u16 LE), its length (u16 LE), its bytes.
    bytes: &'a [u8],
}

impl<'a> Updates<'a> {
    /// How many there are.
    pub fn len(&self) -> usize {
        self.count.into()
    }

    /// Whether there are none: the state stays as it is.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Each update, in order.
    pub fn iter(&self) -> impl Iterator<Item = Update<'a>> {
        let mut rest = self.bytes;
        (0..self.count).map_while(move |_| {
            let (update, after) = split_update(rest)?;
            rest = after;
            Some(update)
        })
    }

    /// Writes every update over `state`, or nothing if `state` is too short
    /// for one of them.
    pub fn apply(&self, state: &mut [u8]) -> Option<()> {
        let end = self
            .iter()
            .map(|update| usize::from(update.offset) + update.bytes.len())
            .max()
            .unwrap_or(0);
        if end > state.len() {
            return None;
        }
        for update in self.iter() {
            let offset = usize::from(update.offset);
            state[offset..offset + update.bytes.len()].copy_from_slice(update.bytes);
        }
        Some(())
    }
}

/// The first update in `bytes`, and what follows it.
fn split_update(bytes: &[u8]) -> Option<(Update<'_>, &[u8])> {
    let (offset, rest) = bytes.split_first_chunk::<2>()?;
    let (len, rest) = rest.split_first_chunk::<2>()?;
    let (update, rest) = rest.split_at_checked(u16::from_le_bytes(*len).into())?;
    let offset = u16::from_le_bytes(*offset);
    Some((
        Update {
            offset,
            bytes: update,
        },
        rest,
    ))
}

/// A `Verify`'s data, in two: its updates and the signature. For a vector
/// account with no state, a key that never changes, the data is the
/// signature alone and there are no updates. For another, the data starts
/// with the updates: their number (u8), then each one's offset in the state
/// (u16 LE), its length (u16 LE) and its bytes. `None` unless each is within
/// `state_len` bytes, and each starts at or after the end of the one before.
pub fn split_verify(data: &[u8], state_len: u16) -> Option<(Updates<'_>, &[u8])> {
    if state_len == 0 {
        return Some((
            Updates {
                count: 0,
                bytes: &[],
            },
            data,
        ));
    }
    let (&count, mut rest) = data.split_first()?;
    let start = rest;
    let mut end = 0;
    for _ in 0..count {
        let (update, after) = split_update(rest)?;
        let offset = usize::from(update.offset);
        if offset < end || offset + update.bytes.len() > usize::from(state_len) {
            return None;
        }
        end = offset + update.bytes.len();
        rest = after;
    }
    let (bytes, signature) = start.split_at(start.len() - rest.len());
    Some((Updates { count, bytes }, signature))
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
        // length, and its signature after the updates, if it has any.
        let data = 2 + 33 * u16_at(instruction, 0)? + 32 + 2;
        let instruction = instruction.get(..data + u16_at(instruction, data - 2)?)?;
        let (_, signature) = split_verify(instruction.get(data..)?, state_len)?;
        let signature = instruction.len() - signature.len();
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
    /// The updates of the state, which the `Advance` writes over the
    /// account's, if the verifier accepts them: it checks the state they make
    /// (see [`Updates::apply`]). The digest covers them. None for a key that
    /// never changes.
    pub updates: Updates<'a>,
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
    // it reads the updates as Vector's `Advance` does.
    if account.get(STATE_LEN..STATE_LEN + 2) != Some(&state_len.to_le_bytes()) {
        return Err(ProgramError::InvalidAccountData);
    }
    let [digest, ..] = rest else {
        return Ok(());
    };
    let identity = account
        .get(IDENTITY..)
        .ok_or(ProgramError::InvalidAccountData)?;
    let (updates, signature) =
        split_verify(data, state_len).ok_or(ProgramError::InvalidInstructionData)?;
    let entry = Entry {
        digest: digest.address().as_array(),
        updates,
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

    /// `updates` as offsets and bytes.
    fn listed<'a>(updates: &Updates<'a>) -> Vec<(u16, &'a [u8])> {
        updates
            .iter()
            .map(|update| (update.offset, update.bytes))
            .collect()
    }

    #[test]
    fn the_state_is_the_first_state_len_bytes_of_the_identity() {
        let identity = [1, 2, 3, 4, 5, 6];
        assert_eq!(state(&account(4, &identity)), Some(&[1, 2, 3, 4][..]));
        // A key that never changes has an empty state.
        assert_eq!(state(&account(0, &identity)), Some(&[][..]));
        // A state longer than the identity is none.
        assert_eq!(state(&account(7, &identity)), None);
    }

    #[test]
    fn a_stateless_verify_is_the_signature_alone() {
        // Bytes that would read as updates are the signature's.
        let (updates, signature) = split_verify(&[1, 0, 0, 1, 0, 7, 9], 0).unwrap();
        assert!(updates.is_empty());
        assert_eq!(signature, &[1, 0, 0, 1, 0, 7, 9]);
        let (updates, signature) = split_verify(&[], 0).unwrap();
        assert!(updates.is_empty() && signature.is_empty());
    }

    #[test]
    fn a_stateful_verify_is_its_updates_then_the_signature() {
        // Two updates: 2 bytes at 0, 1 byte at 5. Then the signature.
        let data = [2, 0, 0, 2, 0, 7, 7, 5, 0, 1, 0, 9, 0xaa, 0xaa];
        let (updates, signature) = split_verify(&data, 8).unwrap();
        assert_eq!(listed(&updates), [(0, &[7, 7][..]), (5, &[9][..])]);
        assert_eq!(updates.len(), 2);
        assert_eq!(signature, &[0xaa, 0xaa]);
        // None at all: the state stays as it is.
        let (updates, signature) = split_verify(&[0, 9], 8).unwrap();
        assert!(updates.is_empty());
        assert_eq!(signature, &[9]);
    }

    #[test]
    fn an_update_stays_within_the_state() {
        // To the end of the state, and no further.
        assert!(split_verify(&[1, 6, 0, 2, 0, 7, 7], 8).is_some());
        assert_eq!(split_verify(&[1, 7, 0, 2, 0, 7, 7], 8), None);
        assert_eq!(split_verify(&[1, 9, 0, 0, 0], 8), None);
        // An offset or a length so large it would wrap.
        assert_eq!(split_verify(&[1, 0xff, 0xff, 2, 0, 7, 7], 8), None);
    }

    #[test]
    fn updates_come_in_order_and_do_not_overlap() {
        // Next to each other.
        assert!(split_verify(&[2, 0, 0, 2, 0, 7, 7, 2, 0, 1, 0, 9], 8).is_some());
        // Over each other, or out of order.
        assert_eq!(split_verify(&[2, 0, 0, 2, 0, 7, 7, 1, 0, 1, 0, 9], 8), None);
        assert_eq!(split_verify(&[2, 5, 0, 1, 0, 9, 0, 0, 1, 0, 7], 8), None);
    }

    #[test]
    fn a_verify_holds_every_update_it_counts() {
        // Fewer updates than counted, bytes past the data, or no count.
        assert_eq!(split_verify(&[2, 0, 0, 1, 0, 7], 8), None);
        assert_eq!(split_verify(&[1, 0, 0, 3, 0, 7], 8), None);
        assert_eq!(split_verify(&[1, 0, 0], 8), None);
        assert_eq!(split_verify(&[], 8), None);
    }

    #[test]
    fn updates_apply_at_their_offsets() {
        let data = [2, 0, 0, 2, 0, 7, 7, 5, 0, 1, 0, 9];
        let (updates, _) = split_verify(&data, 8).unwrap();
        let mut state = [5; 8];
        assert_eq!(updates.apply(&mut state), Some(()));
        assert_eq!(state, [7, 7, 5, 5, 5, 9, 5, 5]);
        // A state too short for them is left as it is.
        let mut short = [5; 5];
        assert_eq!(updates.apply(&mut short), None);
        assert_eq!(short, [5; 5]);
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
        // Two updates, 12 bytes, then a signature of 3.
        let data = [2, 0, 0, 2, 0, 7, 7, 5, 0, 1, 0, 9, 9, 9, 9];
        let accounts = [(0, VECTOR), (0, DIGEST)];
        let sysvar = sysvar(&[(&accounts, VERIFIER, &data)], 0);
        let signature = 4 + 2 + 66 + 32 + 2 + 12;
        let expected = [
            &sysvar[..4 + 2 + 33 + 1],
            &sysvar[4 + 2 + 33 + 1 + 32..signature],
            &sysvar[signature + 3..],
        ]
        .concat();
        assert_eq!(covered(&sysvar, 0..1, &[8]), Some(expected));
        // Updates past the state are no `Verify`'s.
        assert_eq!(covered(&sysvar, 0..1, &[4]), None);
        // The same bytes, read as a stateless key's, leave out all the data.
        assert_ne!(covered(&sysvar, 0..1, &[0]), covered(&sysvar, 0..1, &[8]));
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

    /// The data of `updates`, as a stateful `Verify` carries them, then a
    /// signature of 2 bytes.
    fn encoded(updates: &[(u16, &[u8])]) -> Vec<u8> {
        let mut data = std::vec![updates.len() as u8];
        for (offset, bytes) in updates {
            data.extend(offset.to_le_bytes());
            data.extend((bytes.len() as u16).to_le_bytes());
            data.extend(*bytes);
        }
        data.extend([0xee, 0xee]);
        data
    }

    /// Applies what `split_verify` takes of `data` to a state of `state_len`
    /// bytes in the middle of a larger buffer, and checks that no byte outside
    /// the state changed. Returns whether it took the data.
    fn writes_within_the_state(data: &[u8], state_len: u16) -> bool {
        const SENTINEL: u8 = 0x5a;
        let Some((updates, _)) = split_verify(data, state_len) else {
            return false;
        };
        let state_len = usize::from(state_len);
        let mut buffer = std::vec![SENTINEL; 64 + state_len + 64];
        let state = &mut buffer[64..64 + state_len];
        state.fill(0);
        // The state is exactly `state_len` bytes, so every update fits.
        assert_eq!(updates.apply(state), Some(()), "{data:?}");
        for update in updates.iter() {
            assert!(
                usize::from(update.offset) + update.bytes.len() <= state_len,
                "{data:?}"
            );
        }
        assert!(buffer[..64].iter().all(|&b| b == SENTINEL), "{data:?}");
        assert!(
            buffer[64 + state_len..].iter().all(|&b| b == SENTINEL),
            "{data:?}"
        );
        true
    }

    /// Every single update, at every offset and of every length up to past the
    /// state, for every state up to 8 bytes: what is taken writes within the
    /// state, and what would reach past it is refused.
    #[test]
    fn no_single_update_writes_past_the_state() {
        let bytes = [7; 12];
        for state_len in 0..=8u16 {
            for offset in 0..=12u16 {
                for len in 0..=12usize {
                    let data = encoded(&[(offset, &bytes[..len])]);
                    let fits = usize::from(offset) + len <= usize::from(state_len);
                    let taken = writes_within_the_state(&data, state_len);
                    // A key with no state takes the data as a signature: no
                    // update at all.
                    match state_len {
                        0 => assert!(taken && split_verify(&data, 0).unwrap().0.is_empty()),
                        _ => assert_eq!(taken, fits, "{offset} + {len} in {state_len}"),
                    }
                }
            }
        }
    }

    /// Lists of updates, drawn from a fixed seed: what is taken writes within
    /// the state, in order and none over another, and every list whose
    /// updates would reach past the state, or overlap, is refused.
    #[test]
    fn no_list_of_updates_writes_past_the_state() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        let bytes = [7; 16];
        let (mut taken, mut refused) = (0, 0);
        for _ in 0..20_000 {
            let state_len = 1 + next(16) as u16;
            let count = next(5) as usize;
            let updates: Vec<(u16, &[u8])> = (0..count)
                .map(|_| (next(20) as u16, &bytes[..next(10) as usize]))
                .collect();
            let mut end = 0;
            let valid = updates.iter().all(|(offset, bytes)| {
                let ok = usize::from(*offset) >= end
                    && usize::from(*offset) + bytes.len() <= usize::from(state_len);
                end = usize::from(*offset) + bytes.len();
                ok
            });
            let data = encoded(&updates);
            assert_eq!(
                writes_within_the_state(&data, state_len),
                valid,
                "{updates:?} in {state_len}"
            );
            if valid {
                taken += 1;
            } else {
                refused += 1;
            }
        }
        // Both kinds are drawn, many times over.
        assert!(
            taken > 1_000 && refused > 1_000,
            "{taken} taken, {refused} refused"
        );
    }

    /// Offsets and lengths at the edge of a u16, whose sum would wrap one: all
    /// past any state.
    #[test]
    fn an_update_at_the_edge_of_a_u16_is_refused() {
        for state_len in [1, 8, u16::MAX] {
            for (offset, len) in [
                (u16::MAX, 1u16),
                (u16::MAX, u16::MAX),
                (1, u16::MAX),
                (state_len, 1),
            ] {
                let mut data = std::vec![1];
                data.extend(offset.to_le_bytes());
                data.extend(len.to_le_bytes());
                data.extend(std::vec![7; usize::from(len)]);
                assert_eq!(split_verify(&data, state_len), None, "{offset} + {len}");
            }
        }
        // The whole of the largest state is one update.
        let mut data = std::vec![1, 0, 0];
        data.extend(u16::MAX.to_le_bytes());
        data.extend(std::vec![7; usize::from(u16::MAX)]);
        assert!(writes_within_the_state(&data, u16::MAX));
    }
}
