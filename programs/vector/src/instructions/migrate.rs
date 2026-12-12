use pinocchio::{
    account::MAX_PERMITTED_DATA_INCREASE, error::ProgramError, AccountView, Address, ProgramResult,
};

use crate::instructions::{complete, store_key, validate_vector_account};

/// # Migrate
///
/// Give a vector account another key, of any verifier. The address, the
/// system PDA and all they hold or control stay.
///
/// It is `Initialize` for an account that exists, signed by its current key:
/// it runs inside a `Passthrough`, which is what makes the vector a signer.
/// As there, a longer identity takes `Initialize` again, without the key,
/// until the verifier returns nothing, and until then nothing acts for the
/// account.
///
/// The new key does not sign, and only its verifier can refuse it here. One
/// that nobody can sign with loses the account.
///
/// > Store the verifier and the key in place of the old ones
/// > Clear the nonce, and complete the account as `Initialize` does. Its new
/// >   first nonce is one it never had, so nothing signed before works after
///
/// Accounts:
///
/// 1. payer:           [signer, mut]
/// 2. vector:          [signer, mut]
/// 3. system_program:  [executable]
/// 4. verifier:        the program that checks the new key's signatures
///
/// Parameters:
///
/// - key: as the verifier reads it
///
/// Account Checks:
/// - Vector: signer, a vector account, past the slot it was created or last
///   migrated in
/// - Payer, SystemProgram, Verifier: not checked, since the CPIs fail on
///   wrong ones
pub struct Migrate<'a> {
    payer: &'a AccountView,
    vector: &'a mut AccountView,
    verifier: Address,
    key: &'a [u8],
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Migrate<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [payer, vector, _system_program, verifier] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        validate_vector_account(vector)?;

        Ok(Self {
            payer,
            vector,
            verifier: *verifier.address(),
            key: data,
        })
    }
}

impl<'a> Migrate<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Migrate as u8);

    pub fn process(&mut self) -> ProgramResult {
        store_key(self.vector, &self.verifier, self.key)?;

        // It grows as a new account does, so it takes as many calls, whatever
        // its length was.
        complete(
            self.payer,
            self.vector,
            &self.verifier,
            MAX_PERMITTED_DATA_INCREASE,
        )
    }
}
