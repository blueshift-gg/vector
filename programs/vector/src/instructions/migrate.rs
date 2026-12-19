use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

use crate::instructions::{store_identity, top_up, validate_vector_account};

/// # Migrate
///
/// Name another key for a vector account, of any verifier. The address, the
/// system PDA and all they hold or control stay.
///
/// It runs inside a `Passthrough`, which is what makes the vector a signer.
/// It takes the hash of the key, not the key, so it costs as little for any
/// key: `Initialize` then gives the account the key, as it gives a new
/// account the key its address is made of, and anyone can send it. Until
/// that completes, nothing acts for the account. An identity under 32 bytes
/// grows to hold the hash: the payer tops up its rent.
///
/// The new key does not sign. One that nobody can sign with, whose bytes are
/// lost, or that its verifier refuses, loses the account and all it holds:
/// from here the account holds only the hash, its nonce is zero, and nothing
/// acts for it, the old key included, until that key's `Initialize` lands.
///
/// > Store the verifier and `SHA256(verifier || key)` in place of the old
/// >   ones: the identity is then a commitment to the key
/// > Clear the nonce. The account's first nonce under the new key is one it
/// >   never had, so nothing signed before works after
/// > Top up the rent for the account's length
///
/// Accounts:
///
/// 1. vector:          [signer, mut]
/// 2. verifier:        the program that checks the new key's signatures
/// 3. payer:           [signer, mut]
/// 4. system_program:  [executable]
///
/// Parameters:
///
/// - state_len: u16 LE, as `Initialize` takes it
/// - key_hash: `SHA256(verifier || key)`, 32 bytes
///
/// Account Checks:
/// - Vector: signer, a vector account, past the slot it was created or last
///   migrated in
/// - Verifier: executable, not the zero address. Not otherwise checked,
///   since `Initialize` calls it
/// - Payer, SystemProgram: not checked, since the CPI fails on wrong ones
pub struct Migrate<'a> {
    payer: &'a AccountView,
    vector: &'a mut AccountView,
    verifier: Address,
    state_len: u16,
    key_hash: &'a [u8; 32],
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Migrate<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [vector, verifier, payer, _system_program] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        validate_vector_account(vector)?;
        // A verifier that is no program, or the zero address an account of
        // zeros names (see `Initialize`), leaves the account with no key
        // that ever completes.
        if verifier.address() == &Address::default() || !verifier.executable() {
            return Err(ProgramError::IncorrectProgramId);
        }
        let Some((state_len, key_hash)) = data
            .split_first_chunk()
            .and_then(|(state_len, rest)| Some((state_len, rest.try_into().ok()?)))
        else {
            return Err(ProgramError::InvalidInstructionData);
        };

        Ok(Self {
            payer,
            vector,
            verifier: *verifier.address(),
            state_len: u16::from_le_bytes(*state_len),
            key_hash,
        })
    }
}

impl<'a> Migrate<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Migrate as u8);

    pub fn process(&mut self) -> ProgramResult {
        store_identity(
            self.vector,
            &self.verifier,
            self.state_len,
            self.key_hash,
            true,
        )?;
        top_up(self.payer, self.vector)
    }
}
