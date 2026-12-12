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
use solana_vector_verifier::EXPAND_LEN;

use crate::state::{latest_slot_hash, VectorAccount, VECTOR_SEED};

/// # Initialize
///
/// Create the vector account for a key and the verifier of its scheme. Anyone
/// can, for any key: only the key's owner can use the account afterwards.
///
/// The identity is the key, then whatever the verifier's `Expand` returns
/// (see [`solana_vector_verifier`]). Vector checks nothing about either: an identity
/// the verifier cannot read only strands the account of whoever created it.
///
/// An account grows [`MAX_PERMITTED_DATA_INCREASE`] bytes an instruction. A
/// longer identity takes this instruction again, until the verifier returns
/// nothing. Until then the account's nonce is zero, so
/// nothing acts for it (see [`VectorAccount::is_initialized`]).
///
/// Idempotent: the calls that register a key land whoever sent some first, and
/// one on a complete account changes nothing. Another verifier or another key
/// than the account was created with is refused.
///
/// > Create the account at the address derived from the verifier and the
/// >   key, holding the key. Or take one whose identity is not complete
/// > Append what the verifier returns, while the account can still grow
/// > Top up the rent for the account's length
/// > Once the verifier returns nothing, write the first nonce,
/// >   `SHA256(seed || latest slot hash)`, and the slot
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
/// - key: as the verifier reads it. On a later call, none or the same key
///
/// Account Checks:
/// - Vector: at the address derived from the verifier and the key, or
///   created with this verifier and, if one is given, this key. A complete
///   one is left as it is
/// - Verifier: not the zero address
/// - Payer, SystemProgram: not checked, since the CPIs fail on wrong ones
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

        // An account of zeros, which anyone can assign to the program, looks
        // like one that waits for the zero address as its verifier. Refusing
        // that address means no call continues such an account.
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
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Initialize as u8);

    pub fn process(&mut self) -> ProgramResult {
        // How far this instruction can grow the account. A new account has no
        // data yet, so it grows from nothing.
        //
        // Note: The addition cannot overflow, since an account holds at most
        // 10 MiB.
        let limit = self.vector.data_len() + MAX_PERMITTED_DATA_INCREASE;

        if self.vector.owned_by(&crate::ID) {
            // Validates the vector account. It exists, so it is continued only
            // with the verifier it was created with, and with no key or the
            // one it was created with.

            // SAFETY: Scoped immutable borrow of the vector account data. No
            // other borrow of account data is alive.
            let waiting = unsafe { VectorAccount::load_unchecked(self.vector.borrow_unchecked())? };
            if waiting.verifier != self.verifier {
                return Err(ProgramError::IncorrectProgramId);
            }
            if !self.key.is_empty() && hashv(&[self.verifier.as_ref(), self.key]) != waiting.seed {
                return Err(ProgramError::InvalidInstructionData);
            }

            // A complete account is left as it is: the instruction is
            // idempotent.
            if waiting.is_initialized() {
                return Ok(());
            }
        } else {
            // Creates the vector account.

            self.create()?;
        }

        // Appends what the verifier's `Expand` returns to the identity so far,
        // as long as the account can still take a whole answer.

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
            // Return data belongs to the last program that set it, which could
            // be one the verifier called. Only the verifier's own is taken.
            if more.program_id() != &self.verifier {
                return Err(ProgramError::IncorrectProgramId);
            }
            self.vector.resize(len + more.as_slice().len())?;
            // SAFETY: Scoped mutable borrow of the vector account data, after
            // the resize. No other borrow of account data is alive: `more` is
            // the return data, not account data.
            unsafe { self.vector.borrow_unchecked_mut()[len..].copy_from_slice(more.as_slice()) };
        };

        // Tops up the rent. Each call leaves the account with the rent for its
        // length now: the next call may be another payer's, in another
        // transaction.

        let rent = Rent::get()?.try_minimum_balance(self.vector.data_len())?;
        if self.vector.lamports() < rent {
            Transfer {
                from: self.payer,
                to: self.vector,
                // Note: The subtraction cannot underflow, since the account
                // holds less than the rent.
                lamports: rent - self.vector.lamports(),
            }
            .invoke()?;
        }

        // Writes the first nonce and the slot, once the identity is complete.

        if complete {
            // SAFETY: Single mutable borrow of the vector account data, after
            // every CPI. No other borrow of account data is alive.
            let (account, _) =
                unsafe { VectorAccount::load_mut_unchecked(self.vector.borrow_unchecked_mut())? };
            account.nonce = hashv(&[&account.seed, &latest_slot_hash()?]);
            account.set_created(Clock::get()?.slot);
        }

        Ok(())
    }

    /// Creates the account holding the key, at the address derived from
    /// `SHA256(verifier || key)`. The address commits to both.
    fn create(&mut self) -> ProgramResult {
        let seed = hashv(&[self.verifier.as_ref(), self.key]);
        let (address, bump) = Address::find_program_address(&[VECTOR_SEED, &seed], &crate::ID);
        if self.vector.address() != &address {
            return Err(ProgramError::InvalidSeeds);
        }

        // Anyone can send lamports to the address before the account exists,
        // and a plain `CreateAccount` refuses an address that holds any. This
        // call funds only the shortfall. It still fails on an account that
        // has data.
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

        // Writes the header and the key.

        let (_, system_bump) = Address::find_program_address(&[address.as_ref()], &crate::ID);

        // SAFETY: Single mutable borrow of the vector account data, after the
        // CPI that created it. No other borrow of account data is alive.
        let (account, identity) =
            unsafe { VectorAccount::load_mut_unchecked(self.vector.borrow_unchecked_mut())? };
        account.seed = seed;
        account.verifier = self.verifier;
        account.bump = bump;
        account.system_bump = system_bump;
        // Note: The lengths are equal, since the account was created with the
        // header's length and the key's.
        identity.copy_from_slice(self.key);

        Ok(())
    }
}
