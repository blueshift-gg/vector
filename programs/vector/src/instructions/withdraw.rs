use pinocchio::{
    error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    AccountView, ProgramResult,
};

use crate::{instructions::check_account_owner, state::VectorAccount};

/// # Withdraw
///
/// Send lamports from a vector account to the receiver: any it holds above
/// its rent.
///
/// It runs inside a `Passthrough`, which is what makes the vector a signer.
///
/// Accounts:
///
/// 1. vector:      [signer, mut]
/// 2. receiver:    [mut]
///
/// Parameters:
///
/// - lamports: u64
///
/// Account Checks:
/// - Vector: signer, a vector account
pub struct Withdraw<'a> {
    vector: &'a mut AccountView,
    receiver: &'a mut AccountView,
    lamports: u64,
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Withdraw<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [vector, receiver] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        // The receiver is not checked: any account can be credited, and one
        // that is the vector itself moves nothing.
        if !vector.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }

        // The signer must be a vector account: see `VectorAccount::load`.
        check_account_owner(vector)?;
        // SAFETY: Scoped immutable borrow of the vector account data. No other
        // borrow of account data is alive.
        unsafe { VectorAccount::load(vector.borrow_unchecked())? };

        let lamports = u64::from_le_bytes(
            data.try_into()
                .map_err(|_| ProgramError::InvalidInstructionData)?,
        );

        Ok(Self {
            vector,
            receiver,
            lamports,
        })
    }
}

impl<'a> Withdraw<'a> {
    pub const DISCRIMINATOR: &'a u8 = &3;

    pub fn process(&mut self) -> ProgramResult {
        // Only what the account holds above its rent. So it is never emptied,
        // which would be a `Close` without its check of the slot the account
        // was created in.
        let rent = Rent::get()?.try_minimum_balance(self.vector.data_len())?;
        if self.lamports > self.vector.lamports().saturating_sub(rent) {
            return Err(ProgramError::InsufficientFunds);
        }

        self.vector
            .set_lamports(self.vector.lamports() - self.lamports);
        self.receiver
            .set_lamports(self.receiver.lamports() + self.lamports);
        Ok(())
    }
}
