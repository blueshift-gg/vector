use pinocchio::{error::ProgramError, AccountView, ProgramResult};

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
            return Err(crate::error::VectorError::NotTopLevel.into());
        }
    }
    Ok(())
}

/// Send all of `account`'s lamports to `receiver`. The runtime removes an
/// account that has none when the transaction ends. A receiver that is the
/// account fails, for the reason given in `Withdraw`.
fn drain(account: &mut AccountView, receiver: &mut AccountView) -> ProgramResult {
    let lamports = receiver
        .lamports()
        .checked_add(account.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    account.set_lamports(0);
    receiver.set_lamports(lamports);
    Ok(())
}
