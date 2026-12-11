use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use solana_nostd_sha256::hashv;

use crate::state::{latest_slot_hash, NonceAccount, VectorAccount, NONCE_TAG};

/// # InitializeNonce
///
/// Make an account a nonce account of a vector (see [`NonceAccount`]). As
/// with the System program's nonce accounts, the caller creates the account
/// first, assigned to this program and `NonceAccount::LEN` bytes long. The
/// new account signs this instruction, as it signs that `CreateAccount`, so
/// no one else can initialize it in between.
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
        let [nonce, vector] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !data.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }

        // `is` goes by owner and length, and a vector account is never that
        // length.
        if !nonce.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if !NonceAccount::is(nonce) {
            return Err(ProgramError::InvalidAccountData);
        }
        // An initialized nonce account names its vector, and no vector's
        // address is zero. So a zero address means the account is new.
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
