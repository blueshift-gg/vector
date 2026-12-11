//! The vector account: a fixed header, then the identity its verifier reads.

use core::mem::{align_of, size_of};

use pinocchio::{account::RefMut, error::ProgramError, sysvars::slot_hashes, AccountView, Address};

use crate::error::VectorError;

/// First seed of every vector account's address: `["vector", seed, [bump]]`.
pub const VECTOR_SEED: &[u8] = b"vector";

/// The header every vector account starts with.
///
/// ```text
/// nonce:    [u8; 32]  // offset   0: what the next signature must be made over
/// seed:     [u8; 32]  // offset  32: SHA-256 of the verifier and the first key
/// verifier: [u8; 32]  // offset  64: the program that checks its signatures
/// created:  u64       // offset  96: the slot it was created in
/// bump:     u8        // offset 104: bump of the account's address
/// system_bump: u8     // offset 105: bump of its system PDA (see `Passthrough`)
/// _pad:     [u8; 6]   // offset 106
/// ```
///
/// The identity follows: the key, and whatever its verifier added to it.
///
/// The struct is plain bytes: `repr(C)`, alignment 1, no padding, and every
/// bit pattern is valid. So account data is read as one in place.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorAccount {
    pub nonce: [u8; 32],
    pub seed: [u8; 32],
    pub verifier: Address,
    pub created: [u8; 8],
    pub bump: u8,
    pub system_bump: u8,
    _pad: [u8; 6],
}

// The identity starts where the verifiers read it. A vector account is
// longer than a nonce account, so the length tells the two apart: neither
// loads as the other.
const _: () = assert!(VectorAccount::HEADER_LEN == vector_verifier::IDENTITY);
const _: () = assert!(VectorAccount::HEADER_LEN > NonceAccount::LEN);

impl VectorAccount {
    /// Length of the header. The identity follows it.
    pub const HEADER_LEN: usize = size_of::<Self>();

    /// A copy of `account`'s header, if it is a vector account of the program.
    /// Every instruction that acts for a vector account loads it this way.
    ///
    /// An instruction that takes the vector as a signer needs this check as
    /// well. A nonce account is the program's too, and its keypair can sign a
    /// transaction, but it does not load. An account that does is a PDA, which
    /// signs only when `Passthrough` signs for it.
    pub fn load(account: &AccountView) -> Result<Self, ProgramError> {
        if !account.owned_by(&crate::ID) {
            return Err(ProgramError::InvalidAccountOwner);
        }
        Self::header(&account.try_borrow()?).copied()
    }

    /// The header at the start of a vector account's data.
    ///
    /// A zero nonce is refused. A real nonce is a SHA-256: of the seed and a
    /// slot hash at first, then of each advance's message. A zero one means an
    /// account of zeros that someone assigned to the program, or an account
    /// whose identity `Initialize` has not finished writing.
    pub fn header(data: &[u8]) -> Result<&Self, ProgramError> {
        let header = data
            .get(..Self::HEADER_LEN)
            // SAFETY: the header is plain bytes.
            .and_then(|header| unsafe { cast::<Self>(header) })
            .ok_or(ProgramError::InvalidAccountData)?;
        if header.nonce == [0; 32] {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(header)
    }

    /// Split a vector account's data into its header and its identity.
    pub fn split(data: &mut [u8]) -> Result<(&mut Self, &mut [u8]), ProgramError> {
        Self::header(data)?;
        Self::unfinished(data)
    }

    /// [`split`](Self::split) without the zero-nonce check, for `Initialize`,
    /// which works on accounts that are not complete yet.
    pub fn unfinished(data: &mut [u8]) -> Result<(&mut Self, &mut [u8]), ProgramError> {
        let (header, identity) = data
            .split_at_mut_checked(Self::HEADER_LEN)
            .ok_or(ProgramError::InvalidAccountData)?;
        // SAFETY: the header is plain bytes.
        let header = unsafe { cast_mut(header) }.ok_or(ProgramError::InvalidAccountData)?;
        Ok((header, identity))
    }
}

/// `bytes` as a `U`, if they are exactly as long.
///
/// # Safety
///
/// Every bit pattern of `U`'s size must be a `U`.
unsafe fn cast<U>(bytes: &[u8]) -> Option<&U> {
    const { assert!(align_of::<U>() == 1) };
    // SAFETY: the length is `U`'s, its alignment is 1, and the caller
    // promises the bits are a `U`.
    (bytes.len() == size_of::<U>()).then(|| unsafe { &*bytes.as_ptr().cast::<U>() })
}

/// [`cast`], mutably.
///
/// # Safety
///
/// As [`cast`].
unsafe fn cast_mut<U>(bytes: &mut [u8]) -> Option<&mut U> {
    const { assert!(align_of::<U>() == 1) };
    // SAFETY: as in `cast`.
    (bytes.len() == size_of::<U>()).then(|| unsafe { &mut *bytes.as_mut_ptr().cast::<U>() })
}

/// The newest entry of the slot hashes sysvar: a slot (u64) and its hash.
/// It is the same for every instruction in a slot and different in the next.
pub fn latest_slot_hash() -> Result<[u8; 40], ProgramError> {
    let mut entry = [0; 40];
    // The entries start after the sysvar's 8-byte length.
    slot_hashes::fetch_into(&mut entry, 8)?;
    Ok(entry)
}

/// What a nonce account's first nonce hashes first:
/// `SHA256("nonce" || address || latest slot hash)`.
pub const NONCE_TAG: &[u8] = b"nonce";

/// A nonce kept in an account of its own, apart from its vector account. A
/// vector can have any number of them. Each is a hash chain of its own, so
/// transactions signed over different nonce accounts land in any order. The
/// vector's key still signs.
///
/// A signature over a nonce account is over `SHA256(its nonce || the vector's
/// nonce)`. That includes the vector's own nonce, so advancing the vector's
/// nonce cancels every signature outstanding over any of its nonce accounts.
///
/// Its address is any account the caller creates, as with the System
/// program's nonce accounts.
///
/// ```text
/// nonce:   [u8; 32]  // offset  0: the current nonce
/// vector:  [u8; 32]  // offset 32: the vector account whose key signs
/// created: u64       // offset 64: the slot it was created in
/// ```
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonceAccount {
    pub nonce: [u8; 32],
    pub vector: Address,
    pub created: [u8; 8],
}

impl NonceAccount {
    pub const LEN: usize = size_of::<Self>();

    /// Whether `account` is a nonce account: owned by the program, and
    /// [`LEN`](Self::LEN) bytes long.
    pub fn is(account: &AccountView) -> bool {
        account.owned_by(&crate::ID) && account.data_len() == Self::LEN
    }

    /// Borrow `account`, which [`is`](Self::is) a nonce account.
    pub fn load(account: &mut AccountView) -> Result<RefMut<'_, Self>, ProgramError> {
        RefMut::try_map(account.try_borrow_mut()?, |data| {
            // SAFETY: the account is plain bytes.
            unsafe { cast_mut::<Self>(data) }.ok_or(ProgramError::InvalidAccountData)
        })
        .map_err(|(_, error)| error)
    }

    /// [`load`](Self::load) `account` as a nonce account of the vector at
    /// `vector`, to sign over it or to close it.
    ///
    /// Both are refused in the slot the account was created in. Its first nonce
    /// includes that slot's latest slot hash, so an account closed and created
    /// again in a later slot starts at a different nonce, and never holds one it
    /// held before.
    pub fn borrow<'a>(
        account: &'a mut AccountView,
        vector: &Address,
        slot: u64,
    ) -> Result<RefMut<'a, Self>, ProgramError> {
        let nonce = Self::load(account)?;
        if &nonce.vector != vector {
            return Err(VectorError::ForeignNonce.into());
        }
        if u64::from_le_bytes(nonce.created) >= slot {
            return Err(VectorError::FreshNonce.into());
        }
        Ok(nonce)
    }
}
