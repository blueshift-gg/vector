use core::slice::from_ref;

use pinocchio::{
    account::MAX_PERMITTED_DATA_INCREASE,
    cpi::{get_return_data, invoke, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::{
    create_program_account_with_minimum_balance_signed, instructions::Transfer,
};
use solana_nostd_sha256::hashv;
use vector_verifier::EXPAND_LEN;

use crate::state::{latest_slot_hash, VectorAccount, VECTOR_SEED};

/// # Initialize
///
/// Create the vector account for a key and the verifier of its scheme.
/// Anyone can, for any key: only the key's owner can use the account
/// afterwards.
///
/// The address is derived from the SHA-256 of the verifier and the key, so
/// it commits to both. The first nonce is derived from that hash and the
/// latest slot hash, so an account that is closed and created again in a
/// later slot starts somewhere new.
///
/// The key is stored as given, and the verifier is asked what follows it
/// (its `Expand`): the identity is the key and all the verifier returns,
/// [`EXPAND_LEN`] bytes a call at most, until it returns nothing. Most
/// return nothing at once. One that expands its key (ML-DSA-44's) fills
/// more than the [`MAX_PERMITTED_DATA_INCREASE`] bytes the runtime lets an
/// account grow in an instruction, so its account takes this instruction
/// again, without a key, until the verifier is done: in one transaction, or
/// several. Until then the account has no nonce, so it is not yet a vector
/// account and nothing acts for it.
///
/// What a verifier returns is its own business, as the key is: it reads
/// both when the key signs, and one it cannot read only strands the account
/// of whoever created it.
///
/// > Create the account at the address for this verifier and key, or take
/// > the one that still waits for the rest of its identity
/// > Append what the verifier returns, while the account can grow
/// > After all of it, write the nonce and the slot
///
/// Accounts:
///
/// 1. payer:           [signer, mut]
/// 2. vector:          [mut]
/// 3. system_program:  [executable]
/// 4. verifier:        the program that checks the key's signatures
///
/// Parameters:
///
/// - key: as the verifier reads it; none on a later call
///
/// Account Checks:
/// - Vector: at the address derived from the verifier and the key, or
///   waiting for this verifier
/// - Verifier: not the zero address; the address commits to it
/// - Payer, SystemProgram: no need to check since the CPIs fail
pub struct Initialize<'a> {
    payer: &'a AccountView,
    vector: &'a mut AccountView,
    verifier: Address,
    key: &'a [u8],
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Initialize<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [payer, vector, _system_program, verifier] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        // The zero address verifies nothing. An account of zeros that
        // anyone assigned to the program names it, and so waits for no
        // verifier.
        if verifier.address() == &Address::default() {
            return Err(ProgramError::IncorrectProgramId);
        }

        Ok(Self {
            payer,
            vector,
            verifier: *verifier.address(),
            key: data,
        })
    }
}

impl<'a> Initialize<'a> {
    pub const DISCRIMINATOR: &'a u8 = &2;

    pub fn process(&mut self) -> ProgramResult {
        // As far as this instruction can grow the account: from nothing,
        // for a new one.
        let limit = self.vector.data_len() + MAX_PERMITTED_DATA_INCREASE;

        if self.vector.owned_by(&crate::ID) {
            // It waits for the rest of its identity, from the verifier it
            // was created with.
            let mut data = self.vector.try_borrow_mut()?;
            let (waiting, _) = VectorAccount::unfinished(&mut data)?;
            if waiting.nonce != [0; 32] {
                return Err(ProgramError::AccountAlreadyInitialized);
            }
            if waiting.verifier != self.verifier {
                return Err(ProgramError::IncorrectProgramId);
            }
            if !self.key.is_empty() {
                return Err(ProgramError::InvalidInstructionData);
            }
        } else {
            self.create()?;
        }

        // The verifier's `Expand`: what follows the identity so far. Asked
        // only while the account can still take a whole answer.
        let vector = *self.vector.address();
        let expand = InstructionView {
            program_id: &self.verifier,
            accounts: &[InstructionAccount::readonly(&vector)],
            data: &[],
        };
        let complete = loop {
            let len = self.vector.data_len();
            if len + EXPAND_LEN > limit {
                break false;
            }
            invoke(&expand, &[&*self.vector])?;
            let Some(more) = get_return_data() else {
                break true;
            };
            // Return data is the last program's to set it: a program the
            // verifier called, perhaps.
            if more.program_id() != &self.verifier {
                return Err(ProgramError::IncorrectProgramId);
            }
            self.vector.resize(len + more.as_slice().len())?;
            self.vector.try_borrow_mut()?[len..].copy_from_slice(more.as_slice());
        };

        // The rent for what it holds now, each time: a later call may be
        // another payer's, in another transaction.
        let shortfall = Rent::get()?
            .try_minimum_balance(self.vector.data_len())?
            .saturating_sub(self.vector.lamports());
        if shortfall > 0 {
            Transfer {
                from: self.payer,
                to: self.vector,
                lamports: shortfall,
            }
            .invoke()?;
        }

        if complete {
            let mut data = self.vector.try_borrow_mut()?;
            let (account, _) = VectorAccount::unfinished(&mut data)?;
            account.nonce = hashv(&[&account.seed, &latest_slot_hash()?]);
            account.created = Clock::get()?.slot.to_le_bytes();
        }
        Ok(())
    }

    /// Create the account at the address of this verifier and key, holding
    /// the key.
    fn create(&mut self) -> ProgramResult {
        let seed = hashv(&[self.verifier.as_ref(), self.key]);
        let (address, bump) = Address::find_program_address(&[VECTOR_SEED, &seed], &crate::ID);
        if self.vector.address() != &address {
            return Err(ProgramError::InvalidSeeds);
        }

        // Anyone can send lamports to the address before it exists, and a
        // plain `CreateAccount` refuses an address that holds any; this
        // funds only the shortfall, and still fails on an account that has
        // data.
        let seeds = [
            Seed::from(VECTOR_SEED),
            Seed::from(&seed),
            Seed::from(from_ref(&bump)),
        ];
        create_program_account_with_minimum_balance_signed(
            self.vector,
            VectorAccount::HEADER_LEN + self.key.len(),
            &crate::ID,
            self.payer,
            None,
            &[Signer::from(&seeds)],
        )?;

        let (_, system_bump) = Address::find_program_address(&[address.as_ref()], &crate::ID);

        let mut data = self.vector.try_borrow_mut()?;
        let (account, identity) = VectorAccount::unfinished(&mut data)?;
        account.seed = seed;
        account.verifier = self.verifier;
        account.bump = bump;
        account.system_bump = system_bump;
        identity.copy_from_slice(self.key);
        Ok(())
    }
}
