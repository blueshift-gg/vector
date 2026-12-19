use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use solana_nostd_sha256::hashv;

use crate::{
    instructions::{check_account_owner, is_nonce_account, top_level_only},
    state::{latest_slot_hash, NonceAccount, VectorAccount, NONCE_TAG},
};

/// # InitializeNonce
///
/// Make an account a nonce account of a vector (see [`NonceAccount`]). As
/// with the System program's nonce accounts, the caller creates the account
/// first, assigned to this program and `NonceAccount::LEN` bytes long. The
/// new account signs this instruction, as it signs that `CreateAccount`, so
/// no one else can initialize it in between.
///
/// It runs only at the top, so only a keypair signs for the nonce account: a
/// program-derived address signs only in a call, an address a `Passthrough`
/// signs as included.
///
/// Anyone can do this, for any vector. Only the vector's key can then sign
/// over the nonce account, or close it.
///
/// > Write `nonce = SHA256("nonce" || address || latest slot hash)`, the
/// >   vector, and the slot
///
/// Accounts:
///
/// 1. nonce:   [signer, mut]
/// 2. vector:
///
/// Parameters: None
///
/// Account Checks:
/// - Nonce: signer, owned by the program, `NonceAccount::LEN` bytes, not
///   initialized
/// - Vector: a vector account
pub struct InitializeNonce<'a> {
    nonce: &'a mut AccountView,
    vector: Address,
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for InitializeNonce<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        top_level_only()?;

        let [nonce, vector] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !data.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }

        // Validates the nonce account: a signer, the program's and of a nonce
        // account's length, and not initialized yet.

        if !nonce.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if !is_nonce_account(nonce) {
            return Err(ProgramError::InvalidAccountData);
        }
        // SAFETY: Scoped immutable borrow of the nonce account data. No other
        // borrow of account data is alive.
        let nonce_account = unsafe { NonceAccount::load_unchecked(nonce.borrow_unchecked())? };
        if nonce_account.is_initialized() {
            return Err(ProgramError::AccountAlreadyInitialized);
        }

        // Validates the vector account.

        check_account_owner(vector)?;
        // SAFETY: Scoped immutable borrow of the vector account data. The
        // borrow of the nonce account data is immutable.
        unsafe { VectorAccount::load(vector.borrow_unchecked())? };

        Ok(Self {
            nonce,
            vector: *vector.address(),
        })
    }
}

impl<'a> InitializeNonce<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::InitializeNonce as u8);

    pub fn process(&mut self) -> ProgramResult {
        // Writes the first nonce, the vector and the slot.

        let address = *self.nonce.address();
        // SAFETY: Single mutable borrow of the nonce account data. No other
        // borrow of account data is alive.
        let nonce = unsafe { NonceAccount::load_mut_unchecked(self.nonce.borrow_unchecked_mut())? };
        nonce.nonce = hashv(&[NONCE_TAG, address.as_ref(), &latest_slot_hash()?]);
        nonce.vector = self.vector;
        nonce.set_created(Clock::get()?.slot);

        Ok(())
    }
}
