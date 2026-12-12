use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, ProgramResult,
};

use crate::{
    instructions::{check_account_owner, close_account},
    state::VectorAccount,
    VectorError,
};

/// # Close
///
/// Close a vector account, sending all of its lamports to the receiver.
/// Nothing else removes one: `Withdraw` leaves it its rent.
///
/// It runs inside a `Passthrough`, which is what makes the vector a signer.
///
/// Accounts:
///
/// 1. vector:      [signer, mut]
/// 2. receiver:    [mut]
///
/// Parameters: None
///
/// Account Checks:
/// - Vector: signer, a vector account, past the slot it was created in
pub struct Close<'a> {
    vector: &'a mut AccountView,
    receiver: &'a mut AccountView,
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Close<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [vector, receiver] = accounts else {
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
        //
        // It does not close in the slot it was created in. Its first nonce is
        // made of its seed and the latest slot hash, so an account closed and
        // created again in one slot would start at the same nonce, and a
        // signature made over it would work again. A later slot's hash differs.
        check_account_owner(vector)?;
        // SAFETY: Scoped immutable borrow of the vector account data. No other
        // borrow of account data is alive.
        let created = unsafe { VectorAccount::load(vector.borrow_unchecked())?.created() };
        if created >= Clock::get()?.slot {
            return Err(VectorError::FreshVector.into());
        }

        Ok(Self { vector, receiver })
    }
}

impl<'a> Close<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Close as u8);

    pub fn process(&mut self) -> ProgramResult {
        close_account(self.vector, self.receiver)
    }
}
