use pinocchio::{
    error::ProgramError, sysvars::instructions::IntrospectedInstruction, AccountView, Address,
    ProgramResult,
};

use crate::{error::VectorError, state::NonceAccount};

pub mod advance;
pub use advance::{Advance, NEVER_EXPIRES, VALID_UNTIL_LEN};

pub mod passthrough;
pub use passthrough::{Passthrough, MAX_SIGNERS};

pub mod initialize;
pub use initialize::Initialize;

pub mod withdraw;
pub use withdraw::Withdraw;

pub mod close;
pub use close::Close;

pub mod initialize_nonce;
pub use initialize_nonce::InitializeNonce;

pub mod close_nonce;
pub use close_nonce::CloseNonce;

/// `Advance` and `Passthrough` read the instructions sysvar, which describes
/// the transaction's top-level instructions. Called from inside another
/// instruction, they would be reading their caller's place in the list.
#[inline(always)]
fn top_level_only() -> Result<(), ProgramError> {
    #[cfg(target_os = "solana")]
    {
        /// Stack height of a top-level (non-CPI) instruction.
        const TRANSACTION_LEVEL_STACK_HEIGHT: u64 = 1;

        if unsafe { pinocchio::syscalls::sol_get_stack_height() } != TRANSACTION_LEVEL_STACK_HEIGHT
        {
            return Err(VectorError::NotTopLevel.into());
        }
    }
    Ok(())
}

/// Checks that the account is owned by the program.
///
/// It comes before any of the account's data is trusted.
#[inline(always)]
fn check_account_owner(account: &AccountView) -> ProgramResult {
    if !account.owned_by(&crate::ID) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    Ok(())
}

/// Returns `true` if the account is a nonce account: owned by the program,
/// and `NonceAccount::LEN` bytes long. A vector account is never that length.
#[inline(always)]
fn is_nonce_account(account: &AccountView) -> bool {
    account.owned_by(&crate::ID) && account.data_len() == NonceAccount::LEN
}

/// Validates a nonce account of the vector at `vector`, before it is signed
/// over or closed.
///
/// Both are refused in the slot the account was created in. Its first nonce
/// includes that slot's latest slot hash, so an account closed and created
/// again in a later slot starts at a different nonce, and never holds one it
/// held before.
#[inline(always)]
fn validate_nonce_account(nonce: &NonceAccount, vector: &Address, slot: u64) -> ProgramResult {
    // An account that is not initialized names no vector, so it is refused
    // here as well.
    if &nonce.vector != vector {
        return Err(VectorError::ForeignNonce.into());
    }
    if nonce.created() >= slot {
        return Err(VectorError::FreshNonce.into());
    }
    Ok(())
}

/// Closes `account`, which leaves it empty and the System program's. So
/// nothing later in the transaction takes it for an account of this program.
#[inline(always)]
fn close_account(account: &mut AccountView, receiver: &mut AccountView) -> ProgramResult {
    // Moves the lamports to the receiver.
    //
    // Note: The addition cannot overflow, since the total lamports supply is
    // bound to `u64::MAX`.
    receiver.set_lamports(receiver.lamports() + account.lamports());
    // Closes the account. No borrow of its data is alive: every instruction
    // ends its borrows before `process`.
    account.close()
}

/// Returns `true` if the account at `index` of `instruction` is the one at
/// `address`.
fn is_account(instruction: &IntrospectedInstruction, index: usize, address: &Address) -> bool {
    instruction
        .get_instruction_account_at(index)
        .is_ok_and(|account| &account.key == address)
}
