use pinocchio::{error::ProgramError, AccountView, ProgramResult};

use crate::instructions::{close_account, validate_vector_account};

/// # Close
///
/// Close a vector account, sending all of its lamports to the receiver.
/// Nothing else removes one: `Withdraw` leaves it its rent.
///
/// Its system PDA stays as it is, lamports included, and so do its nonce
/// accounts and whatever else names the address, for whoever controls it
/// next: after a `Migrate`, whoever holds the key the account was created
/// with, which can `Initialize` it again. Empty and close them first.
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
        if !data.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }

        validate_vector_account(vector)?;

        Ok(Self { vector, receiver })
    }
}

impl<'a> Close<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Close as u8);

    pub fn process(&mut self) -> ProgramResult {
        close_account(self.vector, self.receiver)
    }
}
