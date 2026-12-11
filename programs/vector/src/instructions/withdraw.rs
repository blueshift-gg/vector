use pinocchio::{error::ProgramError, AccountView, ProgramResult};

use crate::state::VectorAccount;

/// # Withdraw
///
/// Send lamports from a vector account to the receiver, but never all of
/// them. The runtime also refuses to leave the account with less than
/// rent-exemption.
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

        // The receiver is not checked. The runtime refuses to debit an account
        // the program does not own, and refuses an instruction that changes the
        // lamports its accounts hold in total, as a receiver that is the vector
        // would.
        if !vector.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }

        // The signer must be a vector account: see `VectorAccount::load`.
        VectorAccount::load(vector)?;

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
        let remaining = self
            .vector
            .lamports()
            .checked_sub(self.lamports)
            // The runtime refuses a balance below rent, but not one of zero:
            // that is how an account closes. So taking every lamport would be
            // a `Close` without its check of the slot the account was created
            // in.
            .filter(|remaining| *remaining != 0)
            .ok_or(ProgramError::InsufficientFunds)?;
        let received = self
            .receiver
            .lamports()
            .checked_add(self.lamports)
            .ok_or(ProgramError::ArithmeticOverflow)?;
        self.vector.set_lamports(remaining);
        self.receiver.set_lamports(received);

        Ok(())
    }
}
