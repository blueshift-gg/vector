//! The program's two accounts: the vector account and the nonce account.
//!
//! Both are plain bytes: `repr(C)`, alignment 1, no padding, and every bit
//! pattern is valid. So account data is read as one in place, and the
//! loaders below are safe functions.

use core::mem::{align_of, size_of};

use pinocchio::{error::ProgramError, Address};

/// First seed of every vector account's address: `["vector", seed, [bump]]`.
pub const VECTOR_SEED: &[u8] = b"vector";

/// The header every vector account starts with.
///
/// The identity follows it: the key, and whatever its verifier added to it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaAccount),
    codama(field("identity", bytes, after)),
    codama(seed(type = string(utf8), value = "vector")),
    codama(seed(name = "seed", type = fixed_size(bytes, 32))),
)]
pub struct VectorAccount {
    /// What the next signature must be made over.
    ///
    /// It is a SHA-256: of the seed and a slot hash at first, then of each
    /// advance's digest. It is zero until `Initialize` has finished writing
    /// the identity.
    pub nonce: [u8; 32],

    /// SHA-256 of the verifier and the first key. The address is made of it,
    /// so neither changes when the account migrates to another key.
    pub seed: [u8; 32],

    /// The program that checks the account's signatures.
    pub verifier: Address,

    /// The slot the account was created in, or last migrated in.
    #[cfg_attr(feature = "idl", codama(type = number(u64)))]
    created: [u8; 8],

    /// Bump of the account's address.
    pub bump: u8,

    /// Bump of the account's system PDA (see `Passthrough`).
    pub system_bump: u8,

    /// Length of the key the account was given. What follows it in the identity
    /// is the verifier's own.
    #[cfg_attr(feature = "idl", codama(type = number(u16)))]
    key_len: [u8; 2],

    /// The length of the account's state: the start of the identity, which
    /// the key changes as it signs and `Advance` writes. 0 for a key that
    /// never changes. Its verifier checks it.
    #[cfg_attr(feature = "idl", codama(type = number(u16)))]
    state_len: [u8; 2],

    /// Not zero while the identity is a commitment to the key `Migrate`
    /// named, `SHA256(verifier || key)`: `Initialize` takes that key alone.
    commitment: u8,

    /// Unused, and left as zero.
    _padding: u8,
}

// The casts below need alignment 1.
const _: () = assert!(align_of::<VectorAccount>() == 1 && align_of::<NonceAccount>() == 1);

// The identity starts where the verifiers read it. A vector account is
// longer than a nonce account, so the length tells the two apart: neither
// loads as the other.
const _: () = assert!(VectorAccount::HEADER_LEN == vector_interface::IDENTITY);
// The key's length is where the verifiers read it.
const _: () = assert!(core::mem::offset_of!(VectorAccount, key_len) == vector_interface::KEY_LEN);
const _: () = assert!(core::mem::offset_of!(VectorAccount, verifier) == vector_interface::VERIFIER);
const _: () =
    assert!(core::mem::offset_of!(VectorAccount, state_len) == vector_interface::STATE_LEN);
const _: () = assert!(VectorAccount::HEADER_LEN > NonceAccount::LEN);

impl VectorAccount {
    /// Length of the header. The identity follows it.
    pub const HEADER_LEN: usize = size_of::<Self>();

    /// Returns `true` if the account is initialized.
    ///
    /// A zero nonce means an account of zeros that someone assigned to the
    /// program, or an account whose identity `Initialize` has not finished
    /// writing. Neither is a vector account.
    #[inline(always)]
    pub fn is_initialized(&self) -> bool {
        self.nonce != [0; 32]
    }

    /// Returns the slot the account was created in.
    #[inline(always)]
    pub fn created(&self) -> u64 {
        u64::from_le_bytes(self.created)
    }

    /// Sets the slot the account was created in.
    #[inline(always)]
    pub fn set_created(&mut self, slot: u64) {
        self.created = slot.to_le_bytes();
    }

    /// Returns the identity of an initialized vector account from its data,
    /// as its key's SDK made it, without what the verifier added after it:
    /// for most keys the public key itself. An update may have changed its
    /// start since: XMSS's `parse_identity` reads its lowest leaf.
    #[inline(always)]
    pub fn identity(bytes: &[u8]) -> Result<&[u8], ProgramError> {
        Self::load(bytes)?;
        let (key, _) =
            vector_interface::key_and_added(bytes).ok_or(ProgramError::InvalidAccountData)?;
        Ok(key)
    }

    /// Sets the length of the key the account was given.
    #[inline(always)]
    pub fn set_key_len(&mut self, len: u16) {
        self.key_len = len.to_le_bytes();
    }

    /// Returns `true` if the identity is a commitment to the key `Migrate`
    /// named.
    #[inline(always)]
    pub fn has_commitment(&self) -> bool {
        self.commitment != 0
    }

    /// Sets whether the identity is a commitment to the key `Migrate` named.
    #[inline(always)]
    pub fn set_commitment(&mut self, commitment: bool) {
        self.commitment = commitment.into();
    }

    /// Returns the length of the account's state.
    #[inline(always)]
    pub fn state_len(&self) -> u16 {
        u16::from_le_bytes(self.state_len)
    }

    /// Sets the length of the account's state.
    #[inline(always)]
    pub fn set_state_len(&mut self, len: u16) {
        self.state_len = len.to_le_bytes();
    }

    /// Returns the header of an initialized vector account from its data.
    ///
    /// Every instruction that acts for a vector account loads it this way,
    /// after checking that the program owns the account. An instruction that
    /// takes the vector as a signer needs both checks as well. A nonce account
    /// is the program's too, and its keypair can sign a transaction, but it is
    /// too short to load. An account that does load is a PDA, which signs only
    /// when `Passthrough` signs for it.
    #[inline(always)]
    pub fn load(bytes: &[u8]) -> Result<&Self, ProgramError> {
        let header = Self::load_unchecked(bytes)?;

        if !header.is_initialized() {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(header)
    }

    /// Returns the header of a vector account from its data.
    ///
    /// This function does not check if the account is initialized.
    #[inline(always)]
    pub fn load_unchecked(bytes: &[u8]) -> Result<&Self, ProgramError> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        // SAFETY: `bytes` holds at least `HEADER_LEN` bytes, and any bytes
        // are a valid `VectorAccount`.
        Ok(unsafe { &*(bytes.as_ptr().cast::<Self>()) })
    }

    /// Returns the header and the identity of an initialized vector account
    /// from its data.
    #[inline(always)]
    pub fn load_mut(bytes: &mut [u8]) -> Result<(&mut Self, &mut [u8]), ProgramError> {
        let (header, identity) = Self::load_mut_unchecked(bytes)?;

        if !header.is_initialized() {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok((header, identity))
    }

    /// Returns the header and the identity of a vector account from its data.
    ///
    /// This function does not check if the account is initialized.
    #[inline(always)]
    pub fn load_mut_unchecked(bytes: &mut [u8]) -> Result<(&mut Self, &mut [u8]), ProgramError> {
        let Some((header, identity)) = bytes.split_at_mut_checked(Self::HEADER_LEN) else {
            return Err(ProgramError::InvalidAccountData);
        };
        // SAFETY: `header` is `HEADER_LEN` bytes, and any bytes are a valid
        // `VectorAccount`.
        Ok((
            unsafe { &mut *(header.as_mut_ptr().cast::<Self>()) },
            identity,
        ))
    }
}

/// The header of the vector account `vector`, read through `rpc`: its `nonce`
/// is what [`Account::at`](crate::Account::at) signs at. An error for an
/// account that is not there, not the program's, or not finished.
#[cfg(feature = "rpc")]
pub async fn fetch_vector_account(
    rpc: &solana_rpc_client::nonblocking::rpc_client::RpcClient,
    vector: &Address,
) -> Result<VectorAccount, crate::SignError> {
    Ok(*VectorAccount::load(&fetch_owned(rpc, vector).await?)?)
}

/// A nonce kept in an account of its own, apart from its vector account. A
/// vector can have any number of them. Each is a hash chain of its own, so
/// transactions signed over different nonce accounts land in any order. The
/// vector's key still signs, and a key that changes as it signs (XMSS)
/// changes the vector account: its transactions land in the order it signed.
///
/// A signature over a nonce account is over `SHA256(its nonce || the vector's
/// nonce)`. That includes the vector's own nonce, so advancing the vector's
/// nonce cancels every signature outstanding over any of its nonce accounts.
///
/// Its address is any account the caller creates, as with the System
/// program's nonce accounts.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaAccount),
    codama(discriminator(size = 72))
)]
pub struct NonceAccount {
    /// The current nonce.
    pub nonce: [u8; 32],

    /// The vector account whose key signs. It is the zero address until
    /// `InitializeNonce`.
    pub vector: Address,

    /// The slot the account was created in.
    #[cfg_attr(feature = "idl", codama(type = number(u64)))]
    created: [u8; 8],
}

impl NonceAccount {
    /// Length of a nonce account.
    pub const LEN: usize = size_of::<Self>();

    /// Returns `true` if the account is initialized.
    ///
    /// An initialized nonce account names its vector, and no vector's address
    /// is zero. So a zero address means the account is new.
    #[inline(always)]
    pub fn is_initialized(&self) -> bool {
        self.vector != Address::default()
    }

    /// Returns the slot the account was created in.
    #[inline(always)]
    pub fn created(&self) -> u64 {
        u64::from_le_bytes(self.created)
    }

    /// Sets the slot the account was created in.
    #[inline(always)]
    pub fn set_created(&mut self, slot: u64) {
        self.created = slot.to_le_bytes();
    }

    /// Returns a nonce account from its data.
    ///
    /// This function does not check if the account is initialized.
    #[inline(always)]
    pub fn load_unchecked(bytes: &[u8]) -> Result<&Self, ProgramError> {
        if bytes.len() != Self::LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        // SAFETY: `bytes` is `LEN` bytes, and any bytes are a valid
        // `NonceAccount`.
        Ok(unsafe { &*(bytes.as_ptr().cast::<Self>()) })
    }

    /// Returns a mutable nonce account from its data.
    ///
    /// This function does not check if the account is initialized.
    #[inline(always)]
    pub fn load_mut_unchecked(bytes: &mut [u8]) -> Result<&mut Self, ProgramError> {
        if bytes.len() != Self::LEN {
            return Err(ProgramError::InvalidAccountData);
        }
        // SAFETY: `bytes` is `LEN` bytes, and any bytes are a valid
        // `NonceAccount`.
        Ok(unsafe { &mut *(bytes.as_mut_ptr().cast::<Self>()) })
    }
}

/// The nonce account `nonce_account`, read through `rpc`: its `nonce` is what
/// a vector signs at over it. An error for an account that is not there, not
/// the program's, or not initialized.
#[cfg(feature = "rpc")]
pub async fn fetch_nonce_account(
    rpc: &solana_rpc_client::nonblocking::rpc_client::RpcClient,
    nonce_account: &Address,
) -> Result<NonceAccount, crate::SignError> {
    let account = *NonceAccount::load_unchecked(&fetch_owned(rpc, nonce_account).await?)?;
    if account.nonce == [0; 32] {
        return Err(format!("{nonce_account}: the nonce account is not initialized").into());
    }
    Ok(account)
}

/// The data of the program's account at `address`: anyone can write what they
/// like in another's.
#[cfg(feature = "rpc")]
async fn fetch_owned(
    rpc: &solana_rpc_client::nonblocking::rpc_client::RpcClient,
    address: &Address,
) -> Result<Vec<u8>, crate::SignError> {
    let account = rpc.get_account(address).await?;
    if account.owner != crate::ID {
        return Err(format!("{address} is not an account of the Vector program").into());
    }
    Ok(account.data)
}
