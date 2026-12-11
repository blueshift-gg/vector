use pinocchio::{error::ProgramError, AccountView, ProgramResult};

use crate::state::VectorAccount;

/// # Withdraw
///
/// Send lamports from the account to the receiver, but not all of them:
/// an account with none is removed, and only `Close` does that. The runtime
/// refuses to leave it with less than rent-exemption.
///
/// It only runs inside a `Passthrough`, which is what makes the account a
/// signer. The owner's signature on the `Advance` covers it.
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
/// - Vector: signer, and a complete vector account of the program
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

        // Account Checks: the runtime refuses to debit an account the
        // program does not own, or to change the lamports an instruction
        // holds in total, so a receiver that is the vector fails.
        if !vector.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }

        // Only a vector account is the vector's to spend. A nonce account is
        // the program's too, and its keypair can sign: it is not a vector.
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
            // Emptying it would close it, without `Close`'s check.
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
