use pinocchio::{
    error::ProgramError,
    sysvars::{
        clock::Clock,
        instructions::{Instructions, IntrospectedInstruction},
        Sysvar,
    },
    AccountView, Address, ProgramResult,
};
use solana_nostd_sha256::hashv;
use vector_verifier::Entry;

use crate::{
    error::VectorError,
    instructions::top_level_only,
    state::{NonceAccount, VectorAccount},
};

/// Length of `Advance` data: `valid_until`, a slot (u64 LE).
pub const VALID_UNTIL_LEN: usize = 8;

/// A `valid_until` that never expires.
pub const NEVER_EXPIRES: u64 = u64::MAX;

/// # Advance
///
/// Check that every listed account signed this transaction, and move each to
/// its next nonce. It checks no signature itself: the instructions right
/// before it are the verifiers' `Verify`s, one for each signer, in order (see
/// [`vector_verifier`]). It runs no CPI: pair it with `Passthrough`.
///
/// A signer's nonce is its vector account's. If one of its nonce accounts is
/// listed right after it, it signs over that one instead, as [`NonceAccount`]
/// describes, and only the nonce account moves.
///
/// > Check the slot is not past `valid_until`
/// > `m = SHA256(the transaction's instructions, without the Verifys)`
/// > For each signer, check that its `Verify` is of its verifier, on its
/// >   account and on the one message. Then
/// >   `m = SHA256(m || its nonce || its Verify's data without the signature)`,
/// >   and store the message as its next nonce, and its next key if it sent one
/// > Check that `m` is the message every signer signed, or fail the transaction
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
///   every signer; `u64::MAX` for none. The message covers it
///
/// Account Checks:
/// - Vector: at least one, each a vector account, each listed once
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

        // Account Checks: `Instructions` checks the sysvar's address.
        if vectors.is_empty() {
            return Err(ProgramError::NotEnoughAccountKeys);
        }

        let valid_until = <[u8; VALID_UNTIL_LEN]>::try_from(data)
            .map_err(|_| ProgramError::InvalidInstructionData)?;

        Ok(Self {
            vectors,
            instructions_sysvar,
            valid_until: u64::from_le_bytes(valid_until),
        })
    }
}

impl<'a> Advance<'a> {
    pub const DISCRIMINATOR: &'a u8 = &0;

    pub fn process(&mut self) -> ProgramResult {
        // Checked before anything is hashed, so an expired transaction fails
        // cheaply.
        let slot = Clock::get()?.slot;
        if slot > self.valid_until {
            return Err(VectorError::Expired.into());
        }

        let instructions = Instructions::try_from(self.instructions_sysvar)?;
        let index = instructions.load_current_index();
        // The `Verify`s are the instructions right before this one, one for each
        // signer. The signers are the accounts that are not nonce accounts.
        let signers = self.vectors.iter().filter(|a| !NonceAccount::is(a)).count();
        let mut verify = u16::try_from(signers)
            .ok()
            .and_then(|signers| index.checked_sub(signers))
            .ok_or(ProgramError::MissingRequiredSignature)?;
        let advance = instructions.load_instruction_at(index.into())?;

        // The message every `Verify` names, read from the first. It is only a
        // claim until the hash below is complete and equal to it. The accounts
        // are written before that comparison: if it fails, the transaction fails
        // and none of those writes is kept.
        let named = instructions
            .load_instruction_at(verify.into())?
            .get_instruction_account_at(1)?
            .key
            .to_bytes();
        // The sysvar starts with the number of instructions and the offset of
        // each (u16 LE each). The instructions follow, and the index of the one
        // that is running comes last. Hashed here: from the first instruction up
        // to the first `Verify`, and from this instruction to the end.
        let sysvar = self.instructions_sysvar.try_borrow()?;
        let start = |index: u16| {
            let offset = sysvar.get(2 + 2 * usize::from(index)..)?.first_chunk()?;
            Some(usize::from(u16::from_le_bytes(*offset)))
        };
        let (Some(before), Some(after)) = (
            start(0)
                .zip(start(verify))
                .and_then(|(first, verify)| sysvar.get(first..verify)),
            start(index).and_then(|advance| sysvar.get(advance..)),
        ) else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let mut message = hashv(&[before, after]);

        let mut accounts = &mut *self.vectors;
        while let [vector, rest @ ..] = core::mem::take(&mut accounts) {
            // A nonce account right after the vector is the one it signs over.
            let has_nonce = rest.first().is_some_and(NonceAccount::is);
            let (nonce, rest) = rest.split_at_mut(has_nonce.into());
            accounts = rest;

            let address = *vector.address();
            // Listed once: its one signature is for the whole transaction.
            let listed = (0..advance.num_account_metas())
                .filter(|&index| is_account(&advance, index, &address))
                .count();
            if listed != 1 {
                return Err(VectorError::ListedTwice.into());
            }
            let mut external = nonce
                .first_mut()
                .map(|nonce| NonceAccount::borrow(nonce, &address, slot))
                .transpose()?;
            if !vector.owned_by(&crate::ID) {
                return Err(ProgramError::InvalidAccountOwner);
            }
            let mut account = vector.try_borrow_mut()?;
            let (header, identity) = VectorAccount::split(&mut account)?;

            // This signer's `Verify` must be of its verifier, on this account and
            // on the message. The `Verify`s are not part of what is hashed, so
            // each part of one is either checked here or hashed below. The message
            // account's writable flag would be neither, so it must be off.
            // Accounts after the first two are the verifier's own business.
            let verified = instructions.load_instruction_at(verify.into())?;
            verify += 1;
            if verified.get_program_id() != &header.verifier
                || !is_account(&verified, 0, &address)
                || !verified
                    .get_instruction_account_at(1)
                    .is_ok_and(|message| message.key.as_array() == &named && !message.is_writable())
            {
                return Err(ProgramError::MissingRequiredSignature);
            }
            let data = verified.get_instruction_data();
            let entry = Entry::parse(&named, data, identity.len())
                .ok_or(ProgramError::InvalidInstructionData)?;

            // The nonce this signature is over, and where the next one is stored.
            let (nonce, next) = match &mut external {
                Some(external) => (
                    hashv(&[&external.nonce, &header.nonce]),
                    &mut external.nonce,
                ),
                None => (header.nonce, &mut header.nonce),
            };
            // Hash in that nonce and the `Verify`'s data without the signature.
            // A next key is part of that data, so the message covers it.
            let signed = &data[..data.len() - entry.signature.len()];
            message = hashv(&[&message, &nonce, signed]);

            if let Some(next_key) = entry.next_key {
                // As long as the identity: `parse` took that many.
                identity.copy_from_slice(next_key);
            }
            *next = named;
        }

        if message != named {
            return Err(ProgramError::MissingRequiredSignature);
        }
        Ok(())
    }
}

/// Whether the account at `index` of `instruction` is the one at `address`.
fn is_account(instruction: &IntrospectedInstruction, index: usize, address: &Address) -> bool {
    instruction
        .get_instruction_account_at(index)
        .is_ok_and(|account| &account.key == address)
}
