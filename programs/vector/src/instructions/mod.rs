use pinocchio::{
    error::ProgramError, sysvars::instructions::IntrospectedInstruction, AccountView, Address,
    ProgramResult,
};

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

/// Close `account`: its lamports go to `receiver`, and it is left empty and
/// the System program's, so nothing later in the transaction takes it for an
/// account of this program.
fn close_account(account: &mut AccountView, receiver: &mut AccountView) -> ProgramResult {
    receiver.set_lamports(receiver.lamports() + account.lamports());
    account.close()
}

/// Whether the account at `index` of `instruction` is the one at `address`.
fn is_account(instruction: &IntrospectedInstruction, index: usize, address: &Address) -> bool {
    instruction
        .get_instruction_account_at(index)
        .is_ok_and(|account| &account.key == address)
}
