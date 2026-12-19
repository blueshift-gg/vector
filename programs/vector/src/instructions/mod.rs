use pinocchio::{
    cpi::{get_return_data, invoke},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{clock::Clock, instructions::IntrospectedInstruction, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::instructions::Transfer;
use solana_nostd_sha256::hashv;
use vector_interface::EXPAND_LEN;

use crate::{
    state::{latest_slot_hash, NonceAccount, VectorAccount},
    VectorError,
};

pub mod advance;
pub use advance::{Advance, VALID_UNTIL_LEN};

pub mod passthrough;
pub use passthrough::Passthrough;

pub mod initialize;
pub use initialize::Initialize;

pub mod withdraw;
pub use withdraw::Withdraw;

pub mod close;
pub use close::Close;

pub mod migrate;
pub use migrate::Migrate;

pub mod initialize_nonce;
pub use initialize_nonce::InitializeNonce;

pub mod close_nonce;
pub use close_nonce::CloseNonce;

/// `Advance` and `Passthrough` read the instructions sysvar, which describes
/// the transaction's top-level instructions. Called from inside another
/// instruction, they would be reading their caller's place in the list.
/// `InitializeNonce` takes its nonce account's signature only from a keypair.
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

/// Validates that a vector account signs, before it is closed or migrated.
/// The signer must be a vector account: see `VectorAccount::load`.
///
/// Both are refused in the slot the account was created or last migrated in.
/// Its first nonce is made of its seed and the latest slot hash, so an account
/// that started over in one slot would be at the same nonce, and a signature
/// made over it would work again. A later slot's hash differs.
#[inline(always)]
fn validate_vector_account(vector: &AccountView) -> ProgramResult {
    if !vector.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    check_account_owner(vector)?;
    // SAFETY: Scoped immutable borrow of the vector account data. No other
    // borrow of account data is alive.
    let created = unsafe { VectorAccount::load(vector.borrow_unchecked())?.created() };
    if created >= Clock::get()?.slot {
        return Err(VectorError::FreshVector.into());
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

/// Makes `identity` all that a vector account holds after its header, its
/// first `state_len` bytes the account's state, and clears the nonce: nothing
/// acts for the account until [`complete`] writes its first. The identity is
/// a key, or with `commitment`, `SHA256(verifier || key)` of the key
/// `Initialize` then takes.
fn store_identity(
    vector: &mut AccountView,
    verifier: &Address,
    state_len: u16,
    identity: &[u8],
    commitment: bool,
) -> ProgramResult {
    vector.resize(VectorAccount::HEADER_LEN + identity.len())?;

    // SAFETY: Single mutable borrow of the vector account data, after the
    // resize. No other borrow of account data is alive: `identity` is
    // instruction data.
    let (account, stored) =
        unsafe { VectorAccount::load_mut_unchecked(vector.borrow_unchecked_mut())? };
    account.nonce = [0; 32];
    account.set_commitment(commitment);
    account.verifier = *verifier;
    // Note: The cast keeps the length, since the runtime takes at most 10 KiB
    // of instruction data.
    account.set_key_len(identity.len() as u16);
    account.set_state_len(state_len);
    // Note: The lengths are equal, since the account was resized to the
    // header's length and the identity's.
    stored.copy_from_slice(identity);

    Ok(())
}

/// Completes a vector account that holds its verifier and its key, as far as
/// it can grow to `limit` bytes. One that needs more has no nonce yet, and
/// `Initialize` continues it.
fn complete(
    payer: &AccountView,
    vector: &mut AccountView,
    verifier: &Address,
    limit: usize,
) -> ProgramResult {
    // Asks the verifier's `Expand` at least once a call, so it checks the
    // account's `state_len` in every one, the first included, and again
    // while the account can still take a whole answer. Every answer but the
    // last is `EXPAND_LEN` bytes, and none is longer.

    let address = *vector.address();
    let instruction = InstructionView {
        program_id: verifier,
        accounts: &[InstructionAccount::readonly(&address)],
        data: &[],
    };
    let complete = loop {
        if expand(&instruction, vector, limit)? {
            break true;
        }
        if vector.data_len() + EXPAND_LEN > limit {
            break false;
        }
    };

    // Each call leaves the account with the rent for its length now: the
    // next call may be another payer's, in another transaction.
    top_up(payer, vector)?;

    // Writes the first nonce and the slot, once the identity is complete.

    if complete {
        // SAFETY: Single mutable borrow of the vector account data, after
        // every CPI. No other borrow of account data is alive.
        let (account, _) =
            unsafe { VectorAccount::load_mut_unchecked(vector.borrow_unchecked_mut())? };
        account.nonce = hashv(&[&account.seed, &latest_slot_hash()?]);
        account.set_created(Clock::get()?.slot);
    }

    Ok(())
}

/// Asks the verifier's `Expand` once, and appends its answer if it fits:
/// whether that was the last. One that does not fit is asked for again by the
/// next call, as the verifier answers from the account's length. The answer
/// is up to 1 KiB, so it lives in a frame of its own, apart from `complete`'s.
#[inline(never)]
fn expand(
    instruction: &InstructionView,
    vector: &mut AccountView,
    limit: usize,
) -> Result<bool, ProgramError> {
    let len = vector.data_len();
    invoke(instruction, &[&*vector])?;
    let Some(more) = get_return_data() else {
        return Ok(true);
    };
    // Return data belongs to the last program that set it, which could be
    // one the verifier called. Only the verifier's own is taken.
    if more.program_id() != instruction.program_id {
        return Err(ProgramError::IncorrectProgramId);
    }
    let more = more.as_slice();
    if len + more.len() > limit {
        return Ok(false);
    }
    vector.resize(len + more.len())?;
    // SAFETY: Scoped mutable borrow of the vector account data, after the
    // resize. No other borrow of account data is alive: `more` is the return
    // data, not account data.
    unsafe { vector.borrow_unchecked_mut()[len..].copy_from_slice(more) };
    Ok(more.len() < EXPAND_LEN)
}

/// Tops up the rent of the vector account for its length now, from `payer`.
#[inline(always)]
fn top_up(payer: &AccountView, vector: &mut AccountView) -> ProgramResult {
    let rent = Rent::get()?.try_minimum_balance(vector.data_len())?;
    if vector.lamports() < rent {
        Transfer {
            from: payer,
            to: vector,
            // Note: The subtraction cannot underflow, since the account
            // holds less than the rent.
            lamports: rent - vector.lamports(),
        }
        .invoke()?;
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
