use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, ProgramResult,
};

use crate::{
    instructions::{check_account_owner, close_account, validate_nonce_account},
    state::{NonceAccount, VectorAccount},
};

/// # CloseNonce
///
/// Send all the lamports of one of a vector's nonce accounts to the receiver,
/// which removes it.
///
/// It runs inside a `Passthrough`, which is what makes the vector a signer.
///
/// Accounts:
///
/// 1. vector:      [signer]
/// 2. nonce:       [mut]
/// 3. receiver:    [mut]
///
/// Parameters: None
///
/// Account Checks:
/// - Vector: signer, a vector account
/// - Nonce: owned by the program, a nonce account of the vector, past the slot it was created in
pub struct CloseNonce<'a> {
    nonce: &'a mut AccountView,
    receiver: &'a mut AccountView,
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for CloseNonce<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [vector, nonce, receiver] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        if !vector.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if !data.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }

        // Validates the vector account. The signer must be a vector account:
        // see `VectorAccount::load`.

        check_account_owner(vector)?;
        // SAFETY: Scoped immutable borrow of the vector account data. No other
        // borrow of account data is alive.
        unsafe { VectorAccount::load(vector.borrow_unchecked())? };

        // Validates the nonce account: see `validate_nonce_account`.

        check_account_owner(nonce)?;
        // SAFETY: Scoped immutable borrow of the nonce account data. No other
        // borrow of account data is alive.
        let nonce_account = unsafe { NonceAccount::load_unchecked(nonce.borrow_unchecked())? };
        validate_nonce_account(nonce_account, vector.address(), Clock::get()?.slot)?;

        Ok(Self { nonce, receiver })
    }
}

impl<'a> CloseNonce<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::CloseNonce as u8);

    pub fn process(&mut self) -> ProgramResult {
        close_account(self.nonce, self.receiver)
    }
}
