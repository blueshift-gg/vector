use core::slice::from_ref;

use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::create_program_account_with_minimum_balance_signed;
use solana_nostd_sha256::{hash, hashv};

use crate::state::{latest_slot_hash, VectorAccount, VECTOR_SEED};

/// # Initialize
///
/// Create the vector account for a key and the verifier of its scheme.
/// Anyone can, for any key: only the key's owner can use the account
/// afterwards.
///
/// The address is derived from the SHA-256 of the verifier and the identity,
/// so it commits to both. The first nonce is derived from that hash and the
/// latest slot hash, so an account that is closed and created again in a
/// later slot starts somewhere new.
///
/// The identity is stored as given. Its verifier reads it when it first
/// signs: one the verifier cannot read only strands the account of whoever
/// created it.
///
/// > Create the account at the address for this verifier and identity
/// > Write the header and the identity
///
/// Accounts:
///
/// 1. payer:           [signer, mut]
/// 2. vector:          [mut]
/// 3. system_program:  [executable]
///
/// Parameters:
///
/// - verifier: the address of the program that checks the key's signatures
/// - identity: the key, as that verifier reads it
///
/// Account Checks:
/// - Vector: at the address derived from the verifier and the identity
/// - Payer, SystemProgram: no need to check since the create CPI fails
pub struct Initialize<'a> {
    payer: &'a AccountView,
    vector: &'a mut AccountView,
    verifier: &'a [u8; 32],
    identity: &'a [u8],
    seed: [u8; 32],
    bump: u8,
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Initialize<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [payer, vector, _system_program] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        // The zero address verifies nothing, and marks an account that is
        // not a vector account.
        let (verifier, identity) = data
            .split_first_chunk()
            .filter(|(verifier, _)| **verifier != [0; 32])
            .ok_or(ProgramError::InvalidInstructionData)?;

        // Account Checks
        let seed = hash(data);
        let (address, bump) = Address::find_program_address(&[VECTOR_SEED, &seed], &crate::ID);
        if vector.address() != &address {
            return Err(ProgramError::InvalidSeeds);
        }

        Ok(Self {
            payer,
            vector,
            verifier,
            identity,
            seed,
            bump,
        })
    }
}

impl<'a> Initialize<'a> {
    pub const DISCRIMINATOR: &'a u8 = &2;

    pub fn process(&mut self) -> ProgramResult {
        // Create the account. Anyone can send lamports to the address before
        // it exists, and a plain `CreateAccount` refuses an address that
        // holds any; this funds only the shortfall, and still fails on an
        // account that has data.
        let seeds = [
            Seed::from(VECTOR_SEED),
            Seed::from(&self.seed),
            Seed::from(from_ref(&self.bump)),
        ];
        create_program_account_with_minimum_balance_signed(
            self.vector,
            VectorAccount::HEADER_LEN + self.identity.len(),
            &crate::ID,
            self.payer,
            None,
            &[Signer::from(&seeds)],
        )?;

        let (_, system_bump) =
            Address::find_program_address(&[self.vector.address().as_ref()], &crate::ID);

        let mut data = self.vector.try_borrow_mut()?;
        let (account, identity) = VectorAccount::create(&mut data, self.verifier)?;
        account.nonce = hashv(&[&self.seed, &latest_slot_hash()?]);
        account.seed = self.seed;
        account.set_created(Clock::get()?.slot);
        account.bump = self.bump;
        account.system_bump = system_bump;
        identity.copy_from_slice(self.identity);
        Ok(())
    }
}
