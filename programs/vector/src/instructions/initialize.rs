use core::slice::from_ref;

use pinocchio::{
    account::MAX_PERMITTED_DATA_INCREASE,
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::{
    create_program_account_with_minimum_balance_signed, instructions::Transfer,
};
use solana_nostd_sha256::hashv;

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
/// An identity too long for a transaction is the data of a source account,
/// which a verifier fills (ML-DSA-44's `Prepare`). The runtime lets an
/// account grow by [`MAX_PERMITTED_DATA_INCREASE`] bytes an instruction, so
/// a long one takes this instruction again, with the same source, until the
/// account holds all of it: in one transaction. Each checks the source
/// against the address. Until the last, the account names no verifier, so
/// it is not yet a vector account and nothing acts for it.
///
/// > Create the account at the address for this verifier and identity, or
/// > grow the one that still waits for the rest of it
/// > Write as much of the identity as fits, and after all of it, the header
///
/// Accounts:
///
/// 1. payer:           [signer, mut]
/// 2. vector:          [mut]
/// 3. system_program:  [executable]
/// 4. source:          optional: its data is the identity
///
/// Parameters:
///
/// - verifier: the address of the program that checks the key's signatures
/// - identity: the key, as that verifier reads it; empty with a source
///
/// Account Checks:
/// - Vector: at the address derived from the verifier and the identity
/// - Source: none, since the address commits to what it holds
/// - Payer, SystemProgram: no need to check since the CPIs fail
pub struct Initialize<'a> {
    payer: &'a AccountView,
    vector: &'a mut AccountView,
    verifier: &'a [u8; 32],
    identity: &'a [u8],
    source: Option<&'a AccountView>,
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Initialize<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let (payer, vector, source) = match accounts {
            [payer, vector, _system_program] => (payer, vector, None),
            [payer, vector, _system_program, source] => (payer, vector, Some(&*source)),
            _ => return Err(ProgramError::NotEnoughAccountKeys),
        };

        // The zero address verifies nothing, and marks an account that is
        // not a vector account.
        let (verifier, identity) = data
            .split_first_chunk()
            .filter(|(verifier, _)| **verifier != [0; 32])
            .ok_or(ProgramError::InvalidInstructionData)?;
        // One identity: the source's, or the parameter.
        if source.is_some() && !identity.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }

        Ok(Self {
            payer,
            vector,
            verifier,
            identity,
            source,
        })
    }
}

impl<'a> Initialize<'a> {
    pub const DISCRIMINATOR: &'a u8 = &2;

    pub fn process(&mut self) -> ProgramResult {
        match self.source {
            Some(source) => self.write(&source.try_borrow()?),
            None => self.write(self.identity),
        }
    }

    fn write(&mut self, identity: &[u8]) -> ProgramResult {
        let seed = hashv(&[self.verifier, identity]);
        let len = VectorAccount::HEADER_LEN + identity.len();
        if self.vector.owned_by(&crate::ID) {
            self.grow(&seed, len)?;
        } else {
            self.create(&seed, len)?;
        }

        let mut data = self.vector.try_borrow_mut()?;
        let (account, stored) = VectorAccount::unfinished(&mut data)?;
        let (fits, rest) = identity
            .split_at_checked(stored.len())
            .ok_or(ProgramError::InvalidAccountData)?;
        stored.copy_from_slice(fits);
        if rest.is_empty() {
            account.verifier = *self.verifier;
            account.nonce = hashv(&[&seed, &latest_slot_hash()?]);
            account.set_created(Clock::get()?.slot);
        }
        Ok(())
    }

    /// Create the account at the address of `seed`, with as much of its
    /// `len` bytes as an instruction may, and the rent for all of them.
    fn create(&mut self, seed: &[u8; 32], len: usize) -> ProgramResult {
        let (address, bump) = Address::find_program_address(&[VECTOR_SEED, seed], &crate::ID);
        if self.vector.address() != &address {
            return Err(ProgramError::InvalidSeeds);
        }

        // Anyone can send lamports to the address before it exists, and a
        // plain `CreateAccount` refuses an address that holds any; this
        // funds only the shortfall, and still fails on an account that has
        // data.
        let seeds = [
            Seed::from(VECTOR_SEED),
            Seed::from(seed),
            Seed::from(from_ref(&bump)),
        ];
        create_program_account_with_minimum_balance_signed(
            self.vector,
            len.min(MAX_PERMITTED_DATA_INCREASE),
            &crate::ID,
            self.payer,
            None,
            &[Signer::from(&seeds)],
        )?;
        if len > MAX_PERMITTED_DATA_INCREASE {
            Transfer {
                from: self.payer,
                to: self.vector,
                lamports: Rent::get()?
                    .try_minimum_balance(len)?
                    .saturating_sub(self.vector.lamports()),
            }
            .invoke()?;
        }

        let (_, system_bump) =
            Address::find_program_address(&[self.vector.address().as_ref()], &crate::ID);

        let mut data = self.vector.try_borrow_mut()?;
        let (account, _) = VectorAccount::unfinished(&mut data)?;
        account.seed = *seed;
        account.bump = bump;
        account.system_bump = system_bump;
        Ok(())
    }

    /// Grow an account that still waits for the rest of the identity of
    /// `seed`, towards `len` bytes.
    fn grow(&mut self, seed: &[u8; 32], len: usize) -> ProgramResult {
        {
            let mut data = self.vector.try_borrow_mut()?;
            let (account, _) = VectorAccount::unfinished(&mut data)?;
            if account.verifier != [0; 32] {
                return Err(ProgramError::AccountAlreadyInitialized);
            }
            // The same verifier and identity as the call that created it.
            if &account.seed != seed {
                return Err(ProgramError::InvalidSeeds);
            }
        }
        self.vector
            .resize(len.min(self.vector.data_len() + MAX_PERMITTED_DATA_INCREASE))
    }
}
