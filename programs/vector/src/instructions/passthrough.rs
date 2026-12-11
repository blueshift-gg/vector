use core::{mem::MaybeUninit, slice::from_ref};

use pinocchio::{
    cpi::{invoke_signed_with_bounds, Seed, Signer, MAX_STATIC_CPI_ACCOUNTS},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::instructions::Instructions,
    AccountView, Address, ProgramResult,
};

use crate::{
    error::VectorError,
    instructions::{check_account_owner, is_account, top_level_only, Advance},
    state::{VectorAccount, VECTOR_SEED},
};

/// Most signers one `Passthrough` takes: the runtime's limit on signers of
/// one call (`MAX_SIGNERS` in Agave's `cpi.rs`).
pub const MAX_SIGNERS: usize = 16;

/// # Passthrough
///
/// Run instructions with one or more vector accounts as their signers. This
/// is how an account moves funds, uses another program, or calls `Withdraw`,
/// `Close` and `CloseNonce` for itself.
///
/// Each signer signs as the vector account, or as its system PDA: the address
/// `[vector address, system_bump]` under this program, which the System
/// program owns. The system PDA is for what only a system account can do,
/// such as `Transfer`, `Allocate` or `Assign`.
///
/// It checks no signature. It requires the transaction's first `Advance` to
/// come earlier and list every signer: `Advance` verified a signature from
/// each account it lists, over the whole transaction, this instruction
/// included. Only one `Advance` can succeed in a transaction, because each
/// one's message would cover the other's signatures.
///
/// > Find the first `Advance`, and check it lists each signer
/// > Invoke each instruction, signing as whichever signers it names
///
/// Accounts:
///
/// 1. instructions_sysvar
/// 2. signers: one vector account each
/// 3. then, for each instruction: its program and its accounts
///
/// Parameters:
///
/// - num_signers: u8
/// - for each signer, what it signs as: 0 the account, 1 its system PDA
/// - num_instructions: u8
/// - for each instruction: num_accounts: u8, data_len: u16, data
///
/// Account Checks:
/// - InstructionsSysvar: the instructions sysvar
/// - Signer: a vector account, listed in the first `Advance`
pub struct Passthrough<'a> {
    instructions_sysvar: &'a AccountView,
    signers: &'a [AccountView],
    signs: &'a [u8],
    remaining: &'a [AccountView],
    instructions: &'a [u8],
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Passthrough<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        top_level_only()?;

        let [instructions_sysvar, accounts @ ..] = &*accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        let [num_signers, data @ ..] = data else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let (signs, instructions) = data
            .split_at_checked((*num_signers).into())
            .ok_or(ProgramError::InvalidInstructionData)?;
        let (signers, remaining) = accounts
            .split_at_checked(signs.len())
            .ok_or(ProgramError::NotEnoughAccountKeys)?;
        if signers.is_empty() {
            return Err(ProgramError::NotEnoughAccountKeys);
        }

        Ok(Self {
            instructions_sysvar,
            signers,
            signs,
            remaining,
            instructions,
        })
    }
}

impl<'a> Passthrough<'a> {
    pub const DISCRIMINATOR: &'a u8 = &1;

    pub fn process(&self) -> ProgramResult {
        // Finds the transaction's first `Advance`.

        let instructions = Instructions::try_from(self.instructions_sysvar)?;
        let advance = (0..instructions.load_current_index())
            .filter_map(|index| instructions.load_instruction_at(index.into()).ok())
            .find(|instruction| {
                instruction.get_program_id() == &crate::ID
                    && instruction.get_instruction_data().first() == Some(Advance::DISCRIMINATOR)
            })
            .ok_or(VectorError::NotAdvanced)?;

        // Validates each signer against that `Advance`, and copies its header:
        // the signing seeds then point at bytes no invoked program can change.

        let mut headers = [const { MaybeUninit::uninit() }; MAX_SIGNERS];
        let headers = fill(
            &mut headers,
            self.signers.iter().map(|signer| {
                // Only a vector account signs: `load` refuses anything else, a
                // nonce account included.
                check_account_owner(signer)?;
                // SAFETY: Scoped immutable borrow of the signer's account data,
                // which is copied. The only other borrow alive is the
                // instructions sysvar's, and it is immutable.
                let header = unsafe { *VectorAccount::load(signer.borrow_unchecked())? };
                let listed = (0..advance.num_account_metas())
                    .any(|index| is_account(&advance, index, signer.address()));
                if !listed {
                    return Err(VectorError::NotAdvanced.into());
                }
                Ok(header)
            }),
        )?;
        let mut authorities = [const { MaybeUninit::uninit() }; MAX_SIGNERS];
        let authorities =
            fill(
                &mut authorities,
                self.signers.iter().zip(self.signs).zip(headers).map(
                    |((signer, signs), header)| Authority::new(signer.address(), *signs, header),
                ),
            )?;

        // Invokes each instruction.

        let Some((num_instructions, mut data)) = self.instructions.split_first() else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let mut accounts = self.remaining;
        for _ in 0..*num_instructions {
            let Some((&[num_accounts, len_low, len_high], rest)) = data.split_first_chunk() else {
                return Err(ProgramError::InvalidInstructionData);
            };
            let data_len = u16::from_le_bytes([len_low, len_high]);
            let (instruction_data, rest) = rest
                .split_at_checked(data_len.into())
                .ok_or(ProgramError::InvalidInstructionData)?;
            data = rest;

            let Some(([program, instruction_accounts @ ..], rest)) =
                accounts.split_at_checked(1 + usize::from(num_accounts))
            else {
                return Err(ProgramError::NotEnoughAccountKeys);
            };
            accounts = rest;

            invoke(program, instruction_accounts, instruction_data, authorities)?;
        }

        // Validates that no data and no account is left over.

        if !data.is_empty() || !accounts.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }

        Ok(())
    }
}

/// An address the passthrough signs as, with its seeds, which point into a
/// copy of the account's header.
enum Authority<'a> {
    /// The vector account: `["vector", seed, [bump]]`.
    Vector {
        address: Address,
        seeds: [Seed<'a>; 3],
    },
    /// Its system PDA, which the program derives: `[vector address,
    /// system_bump]`.
    System {
        address: Address,
        seeds: [Seed<'a>; 2],
    },
}

impl<'a> Authority<'a> {
    /// The vector at `vector` with `header`, signing as `signs` says.
    fn new(
        vector: &'a Address,
        signs: u8,
        header: &'a VectorAccount,
    ) -> Result<Self, ProgramError> {
        Ok(match signs {
            0 => Self::Vector {
                address: *vector,
                seeds: [
                    Seed::from(VECTOR_SEED),
                    Seed::from(&header.seed),
                    Seed::from(from_ref(&header.bump)),
                ],
            },
            1 => {
                let bump = from_ref(&header.system_bump);
                Self::System {
                    address: Address::create_program_address(&[vector.as_ref(), bump], &crate::ID)?,
                    seeds: [Seed::from(vector.as_ref()), Seed::from(bump)],
                }
            }
            _ => return Err(ProgramError::InvalidInstructionData),
        })
    }

    fn address(&self) -> &Address {
        match self {
            Self::Vector { address, .. } | Self::System { address, .. } => address,
        }
    }

    fn signer(&self) -> Signer<'_, '_> {
        match self {
            Self::Vector { seeds, .. } => Signer::from(seeds),
            Self::System { seeds, .. } => Signer::from(seeds),
        }
    }
}

/// Invokes one instruction, each authority signing wherever it appears: at
/// most `MAX_STATIC_CPI_ACCOUNTS` (64) accounts, all on the stack.
#[inline(never)]
fn invoke(
    program: &AccountView,
    accounts: &[AccountView],
    data: &[u8],
    authorities: &[Authority],
) -> ProgramResult {
    let is =
        |authority: &Authority, account: &AccountView| account.address() == authority.address();

    let mut metas = [const { MaybeUninit::uninit() }; MAX_STATIC_CPI_ACCOUNTS];
    let metas = fill(
        &mut metas,
        accounts.iter().map(|account| {
            let mut meta = InstructionAccount::from(account);
            meta.is_signer |= authorities.iter().any(|authority| is(authority, account));
            Ok(meta)
        }),
    )?;
    // Only the authorities the instruction names sign it: each costs the
    // runtime a derivation.
    let mut signers = [const { MaybeUninit::uninit() }; MAX_SIGNERS];
    let signers = fill(
        &mut signers,
        authorities
            .iter()
            .filter(|authority| accounts.iter().any(|account| is(authority, account)))
            .map(|authority| Ok(authority.signer())),
    )?;

    call(
        &InstructionView {
            program_id: program.address(),
            accounts: metas,
            data,
        },
        accounts,
        signers,
    )
}

/// The call itself. pinocchio lays its accounts out on the stack, so this
/// frame holds them and `invoke`'s holds the rest: SBF allows 4 KB a frame.
#[inline(never)]
fn call(
    instruction: &InstructionView,
    accounts: &[AccountView],
    signers: &[Signer],
) -> ProgramResult {
    invoke_signed_with_bounds::<MAX_STATIC_CPI_ACCOUNTS, _>(instruction, accounts, signers)
}

/// Writes `items` to the front of `buffer` and returns them, or the first
/// error. More items than `buffer` holds is `InvalidArgument`.
fn fill<T>(
    buffer: &mut [MaybeUninit<T>],
    items: impl Iterator<Item = Result<T, ProgramError>>,
) -> Result<&[T], ProgramError> {
    let mut len = 0;
    for item in items {
        buffer
            .get_mut(len)
            .ok_or(ProgramError::InvalidArgument)?
            .write(item?);
        len += 1;
    }
    // SAFETY: the first `len` slots were written.
    Ok(unsafe { core::slice::from_raw_parts(buffer.as_ptr().cast(), len) })
}
