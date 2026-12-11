use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, ProgramResult,
};

use crate::{error::VectorError, state::VectorAccount};

/// # Close
///
/// Send all of a vector account's lamports to the receiver. The runtime
/// removes an account with no lamports at the end of the transaction.
/// Nothing else empties a vector account: `Withdraw` leaves it some.
///
/// It only runs inside a `Passthrough`, which is what makes the vector a
/// signer. The owner's signature on the `Advance` covers it.
///
/// Accounts:
///
/// 1. vector:      [signer, mut]
/// 2. receiver:    [mut]
///
/// Parameters: None
///
/// Account Checks:
/// - Vector: signer, and a complete vector account of the program, past the
///   slot it was created in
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

        // Only a vector account closes here: a nonce account's own keypair
        // can sign too, and it is not one. An account closed and created
        // again in the slot it was created in would start from a nonce it
        // held before.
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

/// Send all of `account`'s lamports to `receiver`. The runtime refuses to
/// debit an account the program does not own, or to change the lamports an
/// instruction holds in total, so a receiver that is the account fails.
pub(super) fn drain(account: &mut AccountView, receiver: &mut AccountView) -> ProgramResult {
    let lamports = receiver
        .lamports()
        .checked_add(account.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    account.set_lamports(0);
    receiver.set_lamports(lamports);
    Ok(())
}
