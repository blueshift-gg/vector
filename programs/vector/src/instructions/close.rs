use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, ProgramResult,
};

use crate::{error::VectorError, state::VectorAccount};

/// # Close
///
/// Send all of a vector account's lamports to the receiver, which removes the
/// account. Nothing else does: `Withdraw` always leaves some.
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

        // The signer must be a vector account: see `VectorAccount::load`.
        //
        // It does not close in the slot it was created in. Its first nonce is
        // made of its seed and the latest slot hash, so an account closed and
        // created again in one slot would start at the same nonce, and a
        // signature made over it would work again. A later slot's hash differs.
        let created = VectorAccount::load(vector)?.created;
        if u64::from_le_bytes(created) >= Clock::get()?.slot {
            return Err(VectorError::FreshVector.into());
        }
        Ok(Self { vector, receiver })
    }
}

impl<'a> Close<'a> {
    pub const DISCRIMINATOR: &'a u8 = &4;

    pub fn process(&mut self) -> ProgramResult {
        drain(self.vector, self.receiver)
    }
}

/// Send all of `account`'s lamports to `receiver`. The runtime removes an
/// account that has none when the transaction ends. A receiver that is the
/// account fails, for the reason given in `Withdraw`.
pub(super) fn drain(account: &mut AccountView, receiver: &mut AccountView) -> ProgramResult {
    let lamports = receiver
        .lamports()
        .checked_add(account.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    account.set_lamports(0);
    receiver.set_lamports(lamports);
    Ok(())
}
