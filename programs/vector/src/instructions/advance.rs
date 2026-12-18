use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, instructions::Instructions, Sysvar},
    AccountView, ProgramResult,
};
use solana_nostd_sha256::hashv;
use vector_interface::{digest_parts, split_verify};
use vector_signer::MAX_PASSTHROUGH_SIGNERS;

use crate::{
    instructions::{
        check_account_owner, is_account, is_nonce_account, top_level_only, validate_nonce_account,
    },
    state::{NonceAccount, VectorAccount},
    VectorError,
};

/// Length of `Advance` data: `valid_until`, a slot (u64 LE).
pub const VALID_UNTIL_LEN: usize = 8;

/// # Advance
///
/// Check that every listed account signed this transaction, and move each to
/// its next nonce. It checks no signature itself: the instructions right
/// before it are one `Verify` per signer, in the order of the signers, and
/// each checks its signer's. It runs no CPI: pair it with `Passthrough`.
///
/// The `Verify` of a signer whose account has a state carries updates of it,
/// which this instruction writes over the account's: a key that signs once
/// names the key after it. Each is within the state, in order, and none over
/// another. One with no state is the signature alone (see
/// [`vector_interface`]).
///
/// A signer's nonce is its vector account's. If one of its nonce accounts is
/// listed right after it, it signs over that one instead, as [`NonceAccount`]
/// describes, and only the nonce account moves.
///
/// > Check the slot is not past `valid_until`
/// > `digest = SHA256(the instructions sysvar, but each Verify's digest
/// >   address and signature)` (see [`digest_parts`]), where each
/// >   signature starts as its account's `state_len` says
/// > For each signer, check that its `Verify` is of its verifier, on its
/// >   account and on the one digest. Then `digest = SHA256(digest || its
/// >   nonce)`, store the digest every `Verify` names as its next nonce, and
/// >   its updates over its state
/// > Check that the digest is the one every signer signed, or fail the
/// >   transaction
///
/// Accounts:
///
/// 1..n. vector:             [mut]   one per signer, each optionally
///                                   followed by its nonce account [mut]
/// n+1.  instructions_sysvar
///
/// Parameters:
///
/// - valid_until: u64 LE, the last slot the transaction may land in, for
///   every signer; `u64::MAX` for none. The digest covers it
///
/// Account Checks:
/// - Vector: at least one, each a vector account, each listed once, each
///   updated only within its `state_len` bytes
/// - Nonce: one of the vector before it, past the slot it was created in
/// - InstructionsSysvar: the instructions sysvar
pub struct Advance<'a> {
    vectors: &'a mut [AccountView],
    instructions_sysvar: &'a AccountView,
    valid_until: u64,
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Advance<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        top_level_only()?;

        let [vectors @ .., instructions_sysvar] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        // The sysvar's address is validated by `Instructions`, in `process`.

        if vectors.is_empty() {
            return Err(ProgramError::NotEnoughAccountKeys);
        }

        // Validates the instruction data.

        let Ok(valid_until) = <[u8; VALID_UNTIL_LEN]>::try_from(data) else {
            return Err(ProgramError::InvalidInstructionData);
        };

        Ok(Self {
            vectors,
            instructions_sysvar,
            valid_until: u64::from_le_bytes(valid_until),
        })
    }
}

impl<'a> Advance<'a> {
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Advance as u8);

    pub fn process(&mut self) -> ProgramResult {
        // Validates the slot, before anything is hashed, so an expired
        // transaction fails cheaply.

        let slot = Clock::get()?.slot;
        if slot > self.valid_until {
            return Err(VectorError::Expired.into());
        }

        // Finds the `Verify`s: the instructions right before this one, one for
        // each signer. The signers are the accounts that are not nonce accounts.

        let instructions = Instructions::try_from(self.instructions_sysvar)?;
        let index = usize::from(instructions.load_current_index());
        let advance = instructions.load_instruction_at(index)?;
        let signers = self
            .vectors
            .iter()
            .filter(|account| !is_nonce_account(account))
            .count();
        if signers > index {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if signers > MAX_PASSTHROUGH_SIGNERS {
            return Err(ProgramError::InvalidArgument);
        }
        // Note: The subtraction cannot underflow, since `signers` is at most
        // `index`.
        let mut verify = index - signers;

        // Reads the digest every `Verify` names, from the first. It is only a
        // claim until the hash below is complete and equal to it. The accounts
        // are written before that comparison: if it fails, the transaction fails
        // and none of those writes is kept.
        let named = instructions
            .load_instruction_at(verify)?
            .get_instruction_account_at(1)?
            .key
            .to_bytes();

        // Reads each signer's `state_len`: where its `Verify`'s signature
        // starts (see `split_verify`).

        let mut state_lens = [0; MAX_PASSTHROUGH_SIGNERS];
        for (state_len, vector) in state_lens.iter_mut().zip(
            self.vectors
                .iter()
                .filter(|account| !is_nonce_account(account)),
        ) {
            check_account_owner(vector)?;
            // SAFETY: Scoped immutable borrow of the vector account data. The
            // only other borrow alive is the instructions sysvar's, and it is
            // immutable.
            *state_len = unsafe { VectorAccount::load(vector.borrow_unchecked())?.state_len() };
        }
        let state_lens = &state_lens[..signers];

        // Hashes the transaction: the instructions sysvar, but two parts of
        // each `Verify` (see `digest_parts`). It fails unless the
        // instructions are as the sysvar holds them.

        let mut digest = {
            let sysvar = self.instructions_sysvar.try_borrow()?;
            let mut parts: [&[u8]; 1 + 3 * MAX_PASSTHROUGH_SIGNERS] =
                [&[]; 1 + 3 * MAX_PASSTHROUGH_SIGNERS];
            let Some(len) = digest_parts(&sysvar, verify..index, state_lens, &mut parts) else {
                return Err(ProgramError::InvalidInstructionData);
            };
            hashv(&parts[..len])
        };

        // Validates and advances each signer.

        let mut accounts = self.vectors.iter_mut().peekable();
        while let Some(vector) = accounts.next() {
            // A nonce account right after the vector is the one it signs over.
            let nonce = accounts.next_if(|next| is_nonce_account(next));

            let address = *vector.address();

            // Validates that the vector is listed once: its one signature is
            // for the whole transaction.

            let listed = (0..advance.num_account_metas())
                .filter(|&index| is_account(&advance, index, &address))
                .count();
            if listed != 1 {
                return Err(VectorError::ListedTwice.into());
            }

            // Validates the nonce account: see `validate_nonce_account`.

            if let Some(nonce) = &nonce {
                // SAFETY: Scoped immutable borrow of the nonce account data. The
                // only other borrow alive is the instructions sysvar's, and it
                // is immutable.
                let nonce = unsafe { NonceAccount::load_unchecked(nonce.borrow_unchecked())? };
                validate_nonce_account(nonce, &address, slot)?;
            }

            // Validates the vector account.

            check_account_owner(vector)?;
            // SAFETY: Single mutable borrow of the vector account data. The only
            // other borrow alive is the instructions sysvar's, which is another
            // account: the program does not own it.
            let (header, identity) =
                unsafe { VectorAccount::load_mut(vector.borrow_unchecked_mut())? };

            // Validates this signer's `Verify`: that the account's verifier
            // checked a signature of it over the digest. The rest of it is
            // hashed.

            let verified = instructions.load_instruction_at(verify)?;
            verify += 1;

            // It is an instruction of this account's verifier.
            if verified.get_program_id() != &header.verifier {
                return Err(ProgramError::MissingRequiredSignature);
            }
            // Its first account is this vector account.
            if !is_account(&verified, 0, &address) {
                return Err(ProgramError::MissingRequiredSignature);
            }
            // Its second account is the digest.
            let Ok(account) = verified.get_instruction_account_at(1) else {
                return Err(ProgramError::MissingRequiredSignature);
            };
            if account.key.as_array() != &named {
                return Err(ProgramError::MissingRequiredSignature);
            }
            // Its updates, which the digest covers, each within the account's
            // state, in order and none over another (see `split_verify`).
            let Some((updates, _)) =
                split_verify(verified.get_instruction_data(), header.state_len())
            else {
                return Err(ProgramError::InvalidInstructionData);
            };
            let Some(state) = identity.get_mut(..usize::from(header.state_len())) else {
                return Err(ProgramError::InvalidAccountData);
            };

            // Finds the nonce this signature is over, and where the next one is
            // stored.

            let (nonce, next) = match nonce {
                Some(nonce) => {
                    // SAFETY: Single mutable borrow of the nonce account data.
                    // The vector account data is borrowed too, and it is another
                    // account: it loaded as at least `HEADER_LEN` bytes, and a
                    // nonce account is `NonceAccount::LEN` bytes, which is fewer.
                    // The instructions sysvar is another account as well: the
                    // program owns a nonce account.
                    let nonce =
                        unsafe { NonceAccount::load_mut_unchecked(nonce.borrow_unchecked_mut())? };
                    (hashv(&[&nonce.nonce, &header.nonce]), &mut nonce.nonce)
                }
                None => (header.nonce, &mut header.nonce),
            };

            // Hashes in that nonce, and stores the next one.

            digest = hashv(&[&digest, &nonce]);
            *next = named;

            // Writes its updates over its state.

            if updates.apply(state).is_none() {
                return Err(ProgramError::InvalidAccountData);
            }
        }

        // Validates that the hash is the digest every signer signed.

        if digest != named {
            return Err(ProgramError::MissingRequiredSignature);
        }

        Ok(())
    }
}
