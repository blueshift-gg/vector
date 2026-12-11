use pinocchio::{
    error::ProgramError,
    sysvars::{
        clock::Clock,
        instructions::{Instructions, IntrospectedInstruction},
        Sysvar,
    },
    AccountView, ProgramResult,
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
/// Check that every listed account signed this transaction, and move each
/// account to its next nonce. It runs no CPI: pair it with `Passthrough`.
///
/// The program checks no signature. Each account names a verifier program,
/// and the instructions right before this one are the verifiers' `Verify`s,
/// one for each signer, in order. Each names the message as an account and
/// fails unless its signature is the account's over it (see
/// [`vector_verifier`]). `Advance` checks that the message is the one this
/// transaction and its signers make.
///
/// Every signer signs the same message: every instruction of the
/// transaction but those `Verify`s, which hold the signatures, the index of
/// this one, and then, for each signer, its nonce and what its `Verify`
/// holds but the signature.
///
/// > Check the slot is not past `valid_until`
/// > Hash the transaction without the `Verify`s
/// > For each account, check that its `Verify` is of its verifier, on it
/// >   and on the one message, and hash in its nonce and its next key
/// > Check that the hash is that message
/// > Store the message as each account's next nonce, and its next key
///
/// A signer signs over its account's own nonce, or over a nonce account of
/// its vector listed right after it: `SHA256(nonce account's nonce ||
/// vector's nonce)` stands in for the nonce, and the message moves the
/// nonce account only. Each nonce account is a chain of its own, so
/// transactions signed over different ones land in any order; moving the
/// vector's own nonce cancels them all.
///
/// An account is listed once: its one signature is over the whole
/// transaction.
///
/// A next key replaces the identity, so an account that takes one signs
/// over its own nonce: over a nonce account, the key would sign again for
/// each.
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
/// - Vector: at least one, each a vector account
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
        // The slot is checked before anything is hashed: an expired one is
        // cheap.
        let slot = Clock::get()?.slot;
        if slot > self.valid_until {
            return Err(VectorError::Expired.into());
        }

        let instructions = Instructions::try_from(self.instructions_sysvar)?;
        let index = instructions.load_current_index();
        // The `Verify`s are the instructions right before this one, as many
        // as there are signers: every account but the nonce accounts.
        let signers = self.vectors.iter().filter(|a| !NonceAccount::is(a)).count();
        let mut verify = u16::try_from(signers)
            .ok()
            .and_then(|signers| index.checked_sub(signers))
            .ok_or(ProgramError::MissingRequiredSignature)?;
        let advance = instructions.load_instruction_at(index.into())?;

        // What every `Verify` names, and so what every key signed: only a
        // claim until the message below is whole and equal to it. The
        // accounts are written before that, and none is kept if it fails.
        let named = instructions
            .load_instruction_at(verify.into())?
            .get_instruction_account_at(1)?
            .key
            .to_bytes();
        let mut message = transaction(self.instructions_sysvar, verify, index)?;

        let mut accounts = &mut *self.vectors;
        while let [vector, rest @ ..] = core::mem::take(&mut accounts) {
            // A nonce account right after the vector holds the nonce it signs.
            let has_nonce = rest.first().is_some_and(NonceAccount::is);
            let (nonce, rest) = rest.split_at_mut(has_nonce as usize);
            accounts = rest;

            let address = vector.address().to_bytes();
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
            let mut account = VectorAccount::borrow(vector)?;
            let (header, identity) = VectorAccount::split(&mut account)?;

            // This signer's `Verify`: of its verifier, on this account and
            // on the message. No signature covers a `Verify`, so the
            // message, which no other instruction names, is read-only:
            // nothing is left to change. Any further account is the
            // verifier's own.
            let verified = instructions.load_instruction_at(verify.into())?;
            verify += 1;
            if verified.get_program_id().as_array() != &header.verifier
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

            // The message takes in the nonce this signature is over, and
            // what the `Verify` holds but the signature: the next key.
            let nonce = match &mut external {
                Some(external) => external.signed(&header.nonce),
                None => header.nonce,
            };
            let signed = &data[..data.len() - entry.signature.len()];
            message = hashv(&[&message, &nonce, signed]);

            if let Some(next_key) = entry.next_key {
                // Over a nonce account, the key it replaces could sign
                // again over another.
                if external.is_some() {
                    return Err(VectorError::KeyRotates.into());
                }
                // As long as the identity: `parse` took that many.
                identity.copy_from_slice(next_key);
            }
            match &mut external {
                Some(external) => external.nonce = named,
                None => header.nonce = named,
            }
        }

        if message != named {
            return Err(ProgramError::MissingRequiredSignature);
        }
        Ok(())
    }
}

/// Whether the account at `index` of `instruction` is the one at `address`.
fn is_account(instruction: &IntrospectedInstruction, index: usize, address: &[u8; 32]) -> bool {
    instruction
        .get_instruction_account_at(index)
        .is_ok_and(|account| account.key.as_array() == address)
}

/// The SHA-256 of every instruction of the transaction as the sysvar holds
/// them, without those from `verify` up to `advance`, and then the index of
/// the executing instruction, which ends the sysvar.
fn transaction(
    instructions_sysvar: &AccountView,
    verify: u16,
    advance: u16,
) -> Result<[u8; 32], ProgramError> {
    let data = instructions_sysvar.try_borrow()?;
    // The sysvar starts with the number of instructions and where each
    // starts in it (u16 LE each).
    let start = |index: u16| {
        let offset = data.get(2 + 2 * usize::from(index)..)?.first_chunk()?;
        Some(usize::from(u16::from_le_bytes(*offset)))
    };
    let before = || data.get(start(0)?..start(verify)?);
    let after = || data.get(start(advance)?..);
    before()
        .zip(after())
        .map(|(before, after)| hashv(&[before, after]))
        .ok_or(ProgramError::InvalidInstructionData)
}
