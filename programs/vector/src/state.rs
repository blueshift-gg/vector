//! The vector account: a fixed header, then the identity its verifier reads.

use core::mem::{align_of, size_of, MaybeUninit};

use pinocchio::{
    account::RefMut,
    error::ProgramError,
    sysvars::{clock::Clock, slot_hashes, Sysvar},
    AccountView,
};
use solana_nostd_sha256::hashv;

use crate::error::VectorError;

/// First seed of every vector account's address: `["vector", seed, [bump]]`.
pub const VECTOR_SEED: &[u8] = b"vector";

/// The header every vector account starts with. It is plain bytes: `repr(C)`
/// with alignment 1, no padding and no invalid bit patterns.
///
/// ```text
/// nonce:    [u8; 32]  // offset   0 — what the next signature must be made over
/// seed:     [u8; 32]  // offset  32 — sha256 of the verifier and the first identity
/// verifier: [u8; 32]  // offset  64 — the program that checks its signatures
/// created:  u64       // offset  96 — the slot it was created in
/// bump:     u8        // offset 104 — PDA bump seed
/// system_bump: u8     // offset 105 — bump of the account's system PDA
/// _pad:     [u8; 6]   // offset 106
/// ```
///
/// The identity follows: the key, as its verifier reads it.
///
/// `Close` refuses the account in its creation slot, so an account closed
/// and created again starts from a slot hash it never had: its first nonce
/// is never one it held before.
///
/// The system PDA, `[vector address, system_bump]`, belongs to the System
/// program: `Passthrough` can sign as it, for what only a system account can
/// do.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorAccount {
    pub nonce: [u8; 32],
    pub seed: [u8; 32],
    pub verifier: [u8; 32],
    created: [u8; 8],
    pub bump: u8,
    pub system_bump: u8,
    _pad: [u8; 6],
}

// The identity starts where the verifiers read it. No vector account is as
// short as a nonce account, so the length tells the two apart.
const _: () = assert!(VectorAccount::HEADER_LEN == vector_verifier::IDENTITY);
const _: () = assert!(VectorAccount::HEADER_LEN > NonceAccount::LEN);

impl VectorAccount {
    /// Length of the header. The identity follows it.
    pub const HEADER_LEN: usize = size_of::<Self>();

    /// The slot the account was created in.
    pub fn created(&self) -> u64 {
        u64::from_le_bytes(self.created)
    }

    /// Record the slot the account is created in.
    pub fn set_created(&mut self, slot: u64) {
        self.created = slot.to_le_bytes();
    }

    /// Check that `account` is a vector account, and return a copy of its
    /// header. Every instruction that acts for a vector account loads it
    /// this way.
    pub fn load(account: &AccountView) -> Result<Self, ProgramError> {
        if !account.owned_by(&crate::ID) {
            return Err(ProgramError::InvalidAccountOwner);
        }
        Self::header(&account.try_borrow()?).copied()
    }

    /// The header at the start of a vector account's data.
    ///
    /// Anyone can assign an account of zeros to the program. Its verifier is
    /// then the zero address, which `Initialize` never stores, so it is not
    /// a vector account.
    pub fn header(data: &[u8]) -> Result<&Self, ProgramError> {
        let header = data
            .get(..Self::HEADER_LEN)
            // SAFETY: the header is plain bytes.
            .and_then(|header| unsafe { cast::<Self>(header) })
            .ok_or(ProgramError::InvalidAccountData)?;
        if header.verifier == [0; 32] {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(header)
    }

    /// Borrow the data of a vector account, to [`split`](Self::split).
    pub fn borrow(account: &mut AccountView) -> Result<RefMut<'_, [u8]>, ProgramError> {
        if !account.owned_by(&crate::ID) {
            return Err(ProgramError::InvalidAccountOwner);
        }
        account.try_borrow_mut()
    }

    /// Split a vector account's data into its header and its identity.
    pub fn split(data: &mut [u8]) -> Result<(&mut Self, &mut [u8]), ProgramError> {
        Self::header(data)?;
        Self::parts(data)
    }

    /// Make the zeroed `data` of a new account a vector account of
    /// `verifier`, and [`split`](Self::split) it.
    pub fn create<'a>(
        data: &'a mut [u8],
        verifier: &[u8; 32],
    ) -> Result<(&'a mut Self, &'a mut [u8]), ProgramError> {
        let (header, identity) = Self::parts(data)?;
        header.verifier = *verifier;
        Ok((header, identity))
    }

    fn parts(data: &mut [u8]) -> Result<(&mut Self, &mut [u8]), ProgramError> {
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
    let mut entry = MaybeUninit::<[u8; 40]>::uninit();
    // SAFETY: the syscall writes all 40 bytes or fails. The entries start
    // after the sysvar's 8-byte length.
    unsafe {
        slot_hashes::fetch_into_unchecked(&mut *entry.as_mut_ptr(), 8)?;
        Ok(entry.assume_init())
    }
}

/// What a nonce account's first nonce hashes first:
/// `SHA256("nonce" || address || latest slot hash)`.
pub const NONCE_TAG: &[u8] = b"nonce";

/// A nonce kept apart from its vector account. A vector can have any number,
/// each its own hash chain, so its transactions need not wait for one
/// another; the vector account still signs. Its address is any the caller
/// creates, as for System nonce accounts; `Close` closes it.
///
/// A signature over it is over [`signed`](Self::signed), which takes in the
/// vector's own nonce too: moving that nonce cancels every signature
/// outstanding over every one of the vector's nonce accounts.
///
/// Its first nonce takes in the slot hash of the slot it is created in, and
/// it neither signs nor closes in that slot. So an account closed and created
/// again never holds a nonce it held before.
///
/// ```text
/// nonce:   [u8; 32]  // offset  0 — the chain's current link
/// vector:  [u8; 32]  // offset 32 — the vector account whose key signs
/// created: u64       // offset 64 — the slot it was created in
/// ```
///
/// No vector account is as short, so the length tells the two apart.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonceAccount {
    pub nonce: [u8; 32],
    pub vector: [u8; 32],
    created: [u8; 8],
}

impl NonceAccount {
    pub const LEN: usize = size_of::<Self>();

    /// A nonce account at `address` of the vector at `vector`, created now.
    pub fn new(address: &[u8; 32], vector: [u8; 32]) -> Result<Self, ProgramError> {
        Ok(Self {
            nonce: hashv(&[NONCE_TAG, address, &latest_slot_hash()?]),
            vector,
            created: Clock::get()?.slot.to_le_bytes(),
        })
    }

    /// Whether `account` is a nonce account: the program's, and [`LEN`](Self::LEN) bytes.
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
    /// `vector`, past the slot it was created in.
    pub fn borrow<'a>(
        account: &'a mut AccountView,
        vector: &[u8; 32],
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

    /// What the vector's key signs over: `SHA256(nonce || vector's nonce)`.
    pub fn signed(&self, vector_nonce: &[u8; 32]) -> [u8; 32] {
        hashv(&[&self.nonce, vector_nonce])
    }
}
