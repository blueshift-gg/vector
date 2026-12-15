use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, instructions::Instructions, Sysvar},
    AccountView, ProgramResult,
};
use solana_nostd_sha256::hashv;
use vector_interface::transaction_parts;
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
/// A signer's identity becomes the next one this instruction gives it, if
/// any: a key that signs once names the key after it (see
/// [`vector_interface`]).
///
/// A signer's nonce is its vector account's. If one of its nonce accounts is
/// listed right after it, it signs over that one instead, as [`NonceAccount`]
/// describes, and only the nonce account moves.
///
/// > Check the slot is not past `valid_until`
/// > `digest = SHA256(the instructions sysvar, but each Verify's digest
/// >   address and data)` (see [`transaction_parts`])
/// > For each signer, check that its `Verify` is of its verifier, on its
/// >   account and on the one digest. Then `digest = SHA256(digest || its
/// >   nonce)`, store the digest every `Verify` names as its next nonce, and
/// >   its next identity, if any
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
/// - nexts: for each signer, in order, `0` if its identity stays, or `1` and
///   the 32 bytes it becomes: only an identity of 32 bytes can. The digest
///   covers them
///
/// Account Checks:
/// - Vector: at least one, each a vector account, each listed once
/// - Nonce: one of the vector before it, past the slot it was created in
/// - InstructionsSysvar: the instructions sysvar
pub struct Advance<'a> {
    vectors: &'a mut [AccountView],
    instructions_sysvar: &'a AccountView,
    valid_until: u64,
    /// Each signer's next identity, if it has one, for the first `listed`.
    nexts: [Option<&'a [u8; 32]>; MAX_PASSTHROUGH_SIGNERS],
    listed: usize,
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

        let Some((valid_until, mut rest)) = data.split_first_chunk::<VALID_UNTIL_LEN>() else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let mut nexts = [None; MAX_PASSTHROUGH_SIGNERS];
        let mut listed = 0;
        while let Some((&tag, after)) = rest.split_first() {
            let Some(slot) = nexts.get_mut(listed) else {
                return Err(ProgramError::InvalidInstructionData);
            };
            rest = match tag {
                0 => after,
                1 => {
                    let Some((next, after)) = after.split_first_chunk() else {
                        return Err(ProgramError::InvalidInstructionData);
                    };
                    *slot = Some(next);
                    after
                }
                _ => return Err(ProgramError::InvalidInstructionData),
            };
            listed += 1;
        }

        Ok(Self {
            vectors,
            instructions_sysvar,
            valid_until: u64::from_le_bytes(*valid_until),
            nexts,
            listed,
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

        // Hashes the transaction: the instructions sysvar, but two parts of
        // each `Verify` (see `transaction_parts`). It fails unless the
        // instructions are as the sysvar holds them.

        let mut digest = {
            let sysvar = self.instructions_sysvar.try_borrow()?;
            let mut verifies = [0; MAX_PASSTHROUGH_SIGNERS];
            let verifies = &mut verifies[..signers];
            verifies
                .iter_mut()
                .zip(verify..)
                .for_each(|(at, i)| *at = i);
            let mut parts: [&[u8]; 1 + 3 * MAX_PASSTHROUGH_SIGNERS] =
                [&[]; 1 + 3 * MAX_PASSTHROUGH_SIGNERS];
            let Some(len) = transaction_parts(&sysvar, verifies, &mut parts) else {
                return Err(ProgramError::InvalidInstructionData);
            };
            hashv(&parts[..len])
        };

        // Validates and advances each signer.

        let mut accounts = self.vectors.iter_mut().peekable();
        let mut nexts = self.nexts.iter();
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

            // Stores its next identity, if it has one.

            if let Some(Some(next)) = nexts.next() {
                let Ok(identity) = <&mut [u8; 32]>::try_from(identity) else {
                    return Err(ProgramError::InvalidAccountData);
                };
                *identity = **next;
            }
        }

        // Validates that the data gave each signer one next identity, or none.

        if self.listed != signers {
            return Err(ProgramError::InvalidInstructionData);
        }

        // Validates that the hash is the digest every signer signed.

        if digest != named {
            return Err(ProgramError::MissingRequiredSignature);
        }

        Ok(())
    }
}
