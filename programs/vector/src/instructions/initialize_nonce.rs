use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use solana_nostd_sha256::hashv;

use crate::state::{latest_slot_hash, NonceAccount, VectorAccount, NONCE_TAG};

/// # InitializeNonce
///
/// Make an account a nonce account of a vector: one more nonce its key can
/// sign over, so its transactions need not wait on one another. As with the
/// System program's nonce accounts, the caller creates the account first,
/// assigned to this program and `NonceAccount::LEN` bytes long. The nonce account signs, as
/// it does that `CreateAccount`, so no one can initialize it in between.
/// Anyone can, for any vector: only the vector's key can advance it, from
/// the next slot, and close it.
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
        let [nonce, vector] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !data.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }

        // Account Checks: a vector account is the program's and never
        // `NonceAccount::LEN` bytes, so it is not a nonce account.
        if !nonce.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if !NonceAccount::is(nonce) {
            return Err(ProgramError::InvalidAccountData);
        }
        // A vector address is never zero, so a zero one is a new account.
        if NonceAccount::load(nonce)?.vector != Address::default() {
            return Err(ProgramError::AccountAlreadyInitialized);
        }
        VectorAccount::load(vector)?;

        Ok(Self {
            nonce,
            vector: *vector.address(),
        })
    }
}

impl<'a> InitializeNonce<'a> {
    pub const DISCRIMINATOR: &'a u8 = &5;

    pub fn process(&mut self) -> ProgramResult {
        let address = *self.nonce.address();
        *NonceAccount::load(self.nonce)? = NonceAccount {
            nonce: hashv(&[NONCE_TAG, address.as_ref(), &latest_slot_hash()?]),
            vector: self.vector,
            created: Clock::get()?.slot.to_le_bytes(),
        };
        Ok(())
    }
}
