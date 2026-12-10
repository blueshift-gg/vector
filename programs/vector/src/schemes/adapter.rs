//! The adapter: every scheme the program does not verify itself.
//!
//! An adapter account names a verifier program, and stores `verifier ||
//! lengths || identity` as `Initialize` was given them. `Advance` does not
//! check its signature: it checks that the instruction before it is the
//! verifier's `Verify` for this account and this part of its data, and that
//! the digest there is the one this transaction makes. The verifier checks
//! the signature over that digest. The transaction lands only if both do.
//!
//! [`vector_verifier`] is what the two programs agree on.

use pinocchio::{
    error::ProgramError,
    sysvars::instructions::{Instructions, INSTRUCTIONS_ID},
    AccountView, ProgramResult,
};
use solana_nostd_sha256::hashv;
use vector_verifier::{Entry, Lengths, Pointer};

use crate::{scheme::Scheme, state::VectorAccount};

/// The scheme byte of every adapter account.
pub const ID: u8 = 8;

/// Length of the verifier's address, which starts what the account stores.
const VERIFIER_LEN: usize = 32;

/// Where the lengths and the identity start in an adapter account: what a
/// `Verify` is pointed at.
pub const STATE: usize = VectorAccount::HEADER_LEN + VERIFIER_LEN;

/// What an adapter account stores before its identity.
pub const PREFIX_LEN: usize = VERIFIER_LEN + Lengths::LEN;

// A verifier may read its identity in place: account data is 8-byte aligned,
// and so is the identity in it.
const _: () = assert!((VectorAccount::HEADER_LEN + PREFIX_LEN).is_multiple_of(8));

/// The scheme of an adapter account whose identity is `identity_len` bytes.
/// Its key is everything the account stores, so the address commits to the
/// verifier and the lengths; its signature is the digest and then the
/// verifier's.
pub const fn of(identity_len: usize, lengths: Lengths) -> Scheme {
    let stored_len = PREFIX_LEN + identity_len;
    Scheme {
        id: ID,
        identity_len: stored_len,
        stored_identity_len: stored_len,
        account_len: VectorAccount::HEADER_LEN + stored_len,
        signature_len: 32 + lengths.signature,
        next_key_len: lengths.next_key,
        initialize,
        // The account is created whole.
        grow: |_, _| Err(ProgramError::InvalidInstructionData),
        advance,
    }
}

/// The scheme of the adapter account that stores `stored`. A next key
/// replaces the identity, so it is as long.
pub fn scheme(stored: &[u8]) -> Result<Scheme, ProgramError> {
    let (_, lengths, identity) = split(stored).ok_or(ProgramError::InvalidInstructionData)?;
    if lengths.next_key != 0 && lengths.next_key != identity.len() {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(of(identity.len(), lengths))
}

/// The verifier, the lengths and the identity an adapter account stores.
fn split(stored: &[u8]) -> Option<(&[u8; VERIFIER_LEN], Lengths, &[u8])> {
    let (verifier, state) = stored.split_first_chunk()?;
    let (lengths, identity) = Lengths::split(state)?;
    Some((verifier, lengths, identity))
}

/// `Initialize`: store the key as given. The verifier checks it when it
/// first signs.
fn initialize(key: &[u8], stored: &mut [u8]) -> ProgramResult {
    // Shorter when the account could not be created at full size.
    if stored.len() != key.len() {
        return Err(ProgramError::InvalidInstructionData);
    }
    stored.copy_from_slice(key);
    Ok(())
}

/// One account's part of `Advance`: take its entry off the front of `data`,
/// check the digest there is the one this transaction makes, and move to it
/// and to the next key. [`verified`] checks the signature was verified.
fn advance(
    stored: &mut [u8],
    nonce: &mut [u8; 32],
    message: &[u8; 32],
    address: &[u8; 32],
    data: &mut &[u8],
) -> ProgramResult {
    let (_, lengths, _) = split(stored).ok_or(ProgramError::InvalidAccountData)?;
    let entry = Entry::take(data, lengths).ok_or(ProgramError::InvalidInstructionData)?;

    let digest = hashv(&[message, nonce, address, entry.next_key]);
    if *entry.digest != digest {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !entry.next_key.is_empty() {
        // As long as the identity: `scheme` checked it.
        stored[PREFIX_LEN..].copy_from_slice(entry.next_key);
    }
    *nonce = digest;
    Ok(())
}

/// Check that the verifier of the account at `vector` verifies its entry,
/// at `entry` in the executing `Advance`'s data: the instruction `back + 1`
/// places before the `Advance` is the verifier's, on this account and the
/// instructions sysvar, pointed at this entry.
///
/// Nothing runs between a `Verify` and its `Advance` but other `Verify`s,
/// so it reads the account as `Advance` finds it.
pub fn verified(
    instructions_sysvar: &AccountView,
    stored: &[u8],
    vector: &[u8; 32],
    entry: usize,
    back: u16,
) -> ProgramResult {
    let (verifier, ..) = split(stored).ok_or(ProgramError::InvalidAccountData)?;
    let instructions = Instructions::try_from(instructions_sysvar)?;
    let advance = instructions.load_current_index();
    let verify = advance
        .checked_sub(back)
        .and_then(|index| index.checked_sub(1))
        .and_then(|index| instructions.load_instruction_at(index.into()).ok())
        .ok_or(ProgramError::MissingRequiredSignature)?;

    let pointer = Pointer {
        state: STATE as u16,
        instruction: advance,
        entry: u16::try_from(entry).map_err(|_| ProgramError::InvalidInstructionData)?,
    };
    let account = |index, address: &[u8; 32]| {
        verify
            .get_instruction_account_at(index)
            .is_ok_and(|account| account.key.as_array() == address)
    };
    if verify.get_program_id().as_array() == verifier
        && account(0, vector)
        && account(1, INSTRUCTIONS_ID.as_array())
        && verify
            .get_instruction_data()
            .starts_with(&pointer.to_bytes())
    {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}
