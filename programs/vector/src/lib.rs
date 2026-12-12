//! Vector: one program for every signing scheme, and no cryptography.
//!
//! A vector account is controlled by a key, and names a verifier: the program
//! that checks that key's signatures ([`vector_verifier`]). Its owner signs a
//! whole transaction off-chain. In that transaction:
//!
//! 1. the verifier's `Verify` checks the signature, over a 32-byte message;
//! 2. [`Advance`] checks that the message is this transaction at the
//!    account's nonce, and stores it as the next nonce;
//! 3. [`Passthrough`] runs instructions with the account as their signer.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_address::declare_id;

pub mod error;
pub mod instructions;
pub use instructions::*;

pub mod state;

// The clients use this crate as a library, for its types and constants.
#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint {
    pinocchio::program_entrypoint!(super::process_instruction);
    // Nothing allocates: every buffer is on the stack. An allocation panics.
    pinocchio::no_allocator!();
    pinocchio::nostd_panic_handler!();
}

declare_id!("vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV");

pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match instruction_data.split_first() {
        // 0 - Advance
        Some((Advance::DISCRIMINATOR, data)) => Advance::try_from((data, accounts))?.process(),
        // 1 - Passthrough
        Some((Passthrough::DISCRIMINATOR, data)) => {
            Passthrough::try_from((data, accounts))?.process()
        }
        // 2 - Initialize
        Some((Initialize::DISCRIMINATOR, data)) => {
            Initialize::try_from((data, accounts))?.process()
        }
        // 3 - Withdraw
        Some((Withdraw::DISCRIMINATOR, data)) => Withdraw::try_from((data, accounts))?.process(),
        // 4 - Close
        Some((Close::DISCRIMINATOR, data)) => Close::try_from((data, accounts))?.process(),
        // 5 - InitializeNonce
        Some((InitializeNonce::DISCRIMINATOR, data)) => {
            InitializeNonce::try_from((data, accounts))?.process()
        }
        // 6 - CloseNonce
        Some((CloseNonce::DISCRIMINATOR, data)) => {
            CloseNonce::try_from((data, accounts))?.process()
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}
