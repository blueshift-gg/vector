use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

use crate::{
    instructions::{store_key, validate_vector_account},
    state::VectorAccount,
};

/// # Migrate
///
/// Name another key for a vector account, of any verifier. The address, the
/// system PDA and all they hold or control stay.
///
/// It runs inside a `Passthrough`, which is what makes the vector a signer.
/// It takes the hash of the key, not the key, so it costs as little for any
/// key: `Initialize` then gives the account the key, as it gives a new
/// account the key its address is made of, and anyone can send it. Until
/// that completes, nothing acts for the account.
///
/// The new key does not sign. One that nobody can sign with, or whose bytes
/// are lost, loses the account.
///
/// > Store the verifier and `SHA256(verifier || key)` in place of the old
/// >   ones, and wait for the key
/// > Clear the nonce. The account's first nonce under the new key is one it
/// >   never had, so nothing signed before works after
///
/// Accounts:
///
/// 1. vector:    [signer, mut]
/// 2. verifier:  the program that checks the new key's signatures
///
/// Parameters:
///
/// - mutable_len: u16 LE, as `Initialize` takes it
/// - key_hash: `SHA256(verifier || key)`, 32 bytes
///
/// Account Checks:
/// - Vector: signer, a vector account, past the slot it was created or last
///   migrated in
/// - Verifier: not checked, since `Initialize` calls it
pub struct Migrate<'a> {
    vector: &'a mut AccountView,
    verifier: Address,
    mutable_len: u16,
    key_hash: &'a [u8; 32],
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Migrate<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [vector, verifier] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        validate_vector_account(vector)?;
        let Some((mutable_len, key_hash)) = data
            .split_first_chunk()
            .and_then(|(mutable_len, rest)| Some((mutable_len, rest.try_into().ok()?)))
        else {
            return Err(ProgramError::InvalidInstructionData);
        };

        Ok(Self {
            vector,
            verifier: *verifier.address(),
            mutable_len: u16::from_le_bytes(*mutable_len),
            key_hash,
        })
    }
}

impl<'a> Migrate<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Migrate as u8);

    pub fn process(&mut self) -> ProgramResult {
        store_key(self.vector, &self.verifier, self.mutable_len, self.key_hash)?;

        // SAFETY: Single mutable borrow of the vector account data, after
        // `store_key`. No other borrow of account data is alive.
        let (account, _) =
            unsafe { VectorAccount::load_mut_unchecked(self.vector.borrow_unchecked_mut())? };
        account.set_awaits_key(true);

        Ok(())
    }
}
