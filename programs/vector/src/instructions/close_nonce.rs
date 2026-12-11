use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, ProgramResult,
};

use crate::{
    instructions::close::drain,
    state::{NonceAccount, VectorAccount},
};

/// # CloseNonce
///
/// Send all the lamports of a nonce account of a vector to the receiver.
/// The runtime removes an account with no lamports at the end of the
/// transaction.
///
/// It only runs inside a `Passthrough`, which is what makes the vector a
/// signer. The owner's signature on the `Advance` covers it.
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
/// - Vector: signer, and a complete vector account of the program
/// - Nonce: a nonce account of the vector, past the slot it was created in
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

        // Only a vector account signs here: a nonce account's own keypair
        // can sign too, and it is not one.
        VectorAccount::load(vector)?;
        NonceAccount::borrow(nonce, &vector.address().to_bytes(), Clock::get()?.slot)?;
        Ok(Self { nonce, receiver })
    }
}

impl<'a> CloseNonce<'a> {
    pub const DISCRIMINATOR: &'a u8 = &6;

    pub fn process(&mut self) -> ProgramResult {
        drain(self.nonce, self.receiver)
    }
}
