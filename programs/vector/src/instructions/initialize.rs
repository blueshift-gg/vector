use core::slice::from_ref;

use pinocchio::{
    account::MAX_PERMITTED_DATA_INCREASE,
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::CreateAccountAllowPrefund;
use solana_nostd_sha256::hashv;

use crate::{
    instructions::{complete, store_identity},
    state::{VectorAccount, VECTOR_SEED},
};

/// # Initialize
///
/// Create the vector account for a key and the verifier of its scheme. Anyone
/// can, for any key: only the key's owner can use the account afterwards.
///
/// The identity is the key, then whatever the verifier's `Expand` returns
/// (see [`vector_interface`]). Vector checks nothing about either: an identity
/// the verifier cannot read only strands the account of whoever created it.
///
/// An account grows [`MAX_PERMITTED_DATA_INCREASE`] bytes an instruction. A
/// longer identity takes this instruction again, until the verifier returns
/// its last answer: nothing, or less than `EXPAND_LEN` bytes. Until then the
/// account's nonce is zero, so nothing acts for it (see
/// [`VectorAccount::is_initialized`]).
///
/// It gives an account that `Migrate` named another key that key, the one
/// whose `SHA256(verifier || key)` it holds, and completes it in the same way.
///
/// Idempotent: the calls that register a key land whoever sent some first, and
/// one on a complete account changes nothing. Until it is complete, another
/// verifier, `state_len` or key than the account holds is refused.
///
/// > Create the account at the address derived from the verifier and the
/// >   key, holding the key. Or take one whose identity is not complete
/// > Append what the verifier returns, while the account can still grow
/// > Top up the rent for the account's length
/// > Once the verifier returns its last answer, write the first nonce,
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
/// - state_len: u16 LE, the length of the account's state: the start of the
///   key, which `Advance` writes (see [`vector_interface`]). The verifier's
///   `Expand` refuses another than its scheme's. On a later call, the same
/// - key: as the verifier reads it, at most `MAX_PERMITTED_DATA_INCREASE`
///   bytes with the header, which is all the call that creates the account
///   can grow it. On a later call, none or the same key
///
/// Account Checks:
/// - Vector: at the address derived from the verifier and the key, or
///   holding this verifier and `state_len` and, if a key is given, that key
///   or a commitment to it. A complete one is left as it is
/// - Verifier: not the zero address
/// - Payer, SystemProgram: not checked, since the CPIs fail on wrong ones
pub struct Initialize<'a> {
    payer: &'a AccountView,
    vector: &'a mut AccountView,
    verifier: Address,
    state_len: u16,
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

        let Some((state_len, key)) = data.split_first_chunk() else {
            return Err(ProgramError::InvalidInstructionData);
        };

        Ok(Self {
            payer,
            vector,
            verifier: *verifier.address(),
            state_len: u16::from_le_bytes(*state_len),
            key,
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
            // with the verifier and `state_len` it holds, and with no key or
            // the one it holds.

            // SAFETY: Scoped immutable borrow of the vector account data. No
            // other borrow of account data is alive.
            let waiting = unsafe { VectorAccount::load_unchecked(self.vector.borrow_unchecked())? };
            if waiting.verifier != self.verifier {
                return Err(ProgramError::IncorrectProgramId);
            }
            if waiting.state_len() != self.state_len {
                return Err(ProgramError::InvalidInstructionData);
            }
            if waiting.has_commitment() {
                // Migrated: the identity is a commitment to the one key it
                // takes, its hash.
                // That key then grows as a new account's does.
                //
                // SAFETY: Scoped immutable borrow of the vector account data.
                // No other borrow of account data is alive.
                let named = unsafe { &self.vector.borrow_unchecked()[VectorAccount::HEADER_LEN..] };
                if named != hashv(&[self.verifier.as_ref(), self.key]) {
                    return Err(ProgramError::InvalidInstructionData);
                }
                store_identity(self.vector, &self.verifier, self.state_len, self.key, false)?;
                return complete(
                    self.payer,
                    self.vector,
                    &self.verifier,
                    MAX_PERMITTED_DATA_INCREASE,
                );
            }

            // A complete account is left as it is: the instruction is
            // idempotent. Its key is not compared, since an update may have
            // changed its start since.
            if waiting.is_initialized() {
                return Ok(());
            }
            // The key it holds: the one it was created with, or since its
            // migration, the one it was committed to.
            //
            // SAFETY: Scoped immutable borrow of the vector account data. No
            // other borrow of account data is alive.
            let held = unsafe { vector_interface::key_and_added(self.vector.borrow_unchecked()) };
            if !self.key.is_empty() && held.map(|(key, _)| key) != Some(self.key) {
                return Err(ProgramError::InvalidInstructionData);
            }
        } else {
            // Creates the vector account.

            self.create()?;
        }

        complete(self.payer, self.vector, &self.verifier, limit)
    }

    /// Creates the account holding the key, at the address derived from
    /// `SHA256(verifier || key)`. The address commits to both.
    fn create(&mut self) -> ProgramResult {
        // The account grows from nothing to its header and the key in this
        // call: a longer key never fits.
        if self.key.len() > MAX_PERMITTED_DATA_INCREASE - VectorAccount::HEADER_LEN {
            return Err(ProgramError::InvalidInstructionData);
        }

        let seed = hashv(&[self.verifier.as_ref(), self.key]);
        let (address, bump) = Address::find_program_address(&[VECTOR_SEED, &seed], &crate::ID);
        if self.vector.address() != &address {
            return Err(ProgramError::InvalidSeeds);
        }

        // Anyone can send lamports to the address before the account exists:
        // this funds only the shortfall. It fails on an account with data.
        let seeds = [
            Seed::from(VECTOR_SEED),
            Seed::from(&seed),
            Seed::from(from_ref(&bump)),
        ];
        CreateAccountAllowPrefund::with_minimum_balance(
            self.payer,
            self.vector,
            (VectorAccount::HEADER_LEN + self.key.len()) as u64,
            &crate::ID,
            None,
        )?
        .invoke_signed(&[Signer::from(&seeds)])?;

        // Writes the key and the rest of the header.

        store_identity(self.vector, &self.verifier, self.state_len, self.key, false)?;

        let (_, system_bump) = Address::find_program_address(&[address.as_ref()], &crate::ID);

        // SAFETY: Single mutable borrow of the vector account data, after the
        // CPI that created it. No other borrow of account data is alive.
        let (account, _) =
            unsafe { VectorAccount::load_mut_unchecked(self.vector.borrow_unchecked_mut())? };
        account.seed = seed;
        account.bump = bump;
        account.system_bump = system_bump;

        Ok(())
    }
}
