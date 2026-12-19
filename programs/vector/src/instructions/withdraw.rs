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
/// It never takes an account below its rent, nor deepens a deficit it
/// already has: one under its rent can still withdraw nothing. So a
/// `Withdraw` that lands is no proof the account is funded to its rent.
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

        // Validates the vector account. It must be a signer, and a vector
        // account: see `VectorAccount::load`.
        //
        // The receiver is not validated: any account can be credited, and one
        // that is the vector itself moves nothing.

        if !vector.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        check_account_owner(vector)?;
        // SAFETY: Scoped immutable borrow of the vector account data. No other
        // borrow of account data is alive.
        unsafe { VectorAccount::load(vector.borrow_unchecked())? };

        // Validates the instruction data.

        let Ok(lamports) = <[u8; 8]>::try_from(data) else {
            return Err(ProgramError::InvalidInstructionData);
        };

        Ok(Self {
            vector,
            receiver,
            lamports: u64::from_le_bytes(lamports),
        })
    }
}

impl<'a> Withdraw<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Withdraw as u8);

    pub fn process(&mut self) -> ProgramResult {
        // Validates the amount: only what the account holds above its rent.
        // So it is never emptied, which would be a `Close` without its check
        // of the slot the account was created in.

        let rent = Rent::get()?.try_minimum_balance(self.vector.data_len())?;
        if self.lamports > self.vector.lamports().saturating_sub(rent) {
            return Err(ProgramError::InsufficientFunds);
        }

        // Moves the lamports out of the vector account.
        //
        // Note: The subtraction cannot underflow, since the amount is at most
        // what the account holds above its rent.
        self.vector
            .set_lamports(self.vector.lamports() - self.lamports);

        // Moves the lamports to the receiver.
        //
        // Note: The addition cannot overflow, since the total lamports supply
        // is bound to `u64::MAX`.
        self.receiver
            .set_lamports(self.receiver.lamports() + self.lamports);

        Ok(())
    }
}
