use core::{
    mem::MaybeUninit,
    slice::{from_raw_parts, from_raw_parts_mut, from_ref},
};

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
        let Some((signs, instructions)) = data.split_at_checked((*num_signers).into()) else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let Some((signers, remaining)) = accounts.split_at_checked(signs.len()) else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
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
        let mut advance = None;
        for index in 0..instructions.load_current_index() {
            let instruction = instructions.load_instruction_at(index.into())?;
            if instruction.get_program_id() == &crate::ID
                && instruction.get_instruction_data().first() == Some(Advance::DISCRIMINATOR)
            {
                advance = Some(instruction);
                break;
            }
        }
        let Some(advance) = advance else {
            return Err(VectorError::NotAdvanced.into());
        };

        // Validates each signer against that `Advance`, and copies its header:
        // the signing seeds then point at bytes no invoked program can change.

        let mut headers = [const { MaybeUninit::uninit() }; MAX_SIGNERS];
        for (index, signer) in self.signers.iter().enumerate() {
            let Some(header) = headers.get_mut(index) else {
                return Err(ProgramError::InvalidArgument);
            };

            // Only a vector account signs: `load` refuses anything else, a
            // nonce account included.
            check_account_owner(signer)?;
            // SAFETY: Scoped immutable borrow of the signer's account data,
            // which is copied. The only other borrow alive is the
            // instructions sysvar's, and it is immutable.
            header.write(unsafe { *VectorAccount::load(signer.borrow_unchecked())? });

            let listed = (0..advance.num_account_metas())
                .any(|index| is_account(&advance, index, signer.address()));
            if !listed {
                return Err(VectorError::NotAdvanced.into());
            }
        }
        // SAFETY: The loop wrote one header for each signer.
        let headers: &[VectorAccount] =
            unsafe { from_raw_parts(headers.as_ptr().cast(), self.signers.len()) };

        // Derives what each signer signs as.

        let mut authorities = [const { MaybeUninit::uninit() }; MAX_SIGNERS];
        for (index, header) in headers.iter().enumerate() {
            let vector = self.signers[index].address();

            let authority = match self.signs[index] {
                // 0 - The vector account.
                0 => Authority {
                    address: *vector,
                    seeds: [
                        Seed::from(VECTOR_SEED),
                        Seed::from(&header.seed),
                        Seed::from(from_ref(&header.bump)),
                    ],
                },
                // 1 - Its system PDA. The empty seed adds nothing to the
                // address, and gives both kinds as many seeds.
                1 => {
                    let bump = from_ref(&header.system_bump);
                    Authority {
                        address: Address::create_program_address(
                            &[vector.as_ref(), bump],
                            &crate::ID,
                        )?,
                        seeds: [
                            Seed::from(&[]),
                            Seed::from(vector.as_ref()),
                            Seed::from(bump),
                        ],
                    }
                }
                _ => return Err(ProgramError::InvalidInstructionData),
            };
            authorities[index].write(authority);
        }
        // SAFETY: The loop wrote one authority for each signer.
        let authorities: &[Authority] =
            unsafe { from_raw_parts(authorities.as_ptr().cast(), self.signers.len()) };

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
            let Some((instruction_data, rest)) = rest.split_at_checked(data_len.into()) else {
                return Err(ProgramError::InvalidInstructionData);
            };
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
struct Authority<'a> {
    address: Address,
    seeds: [Seed<'a>; 3],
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
    if accounts.len() > MAX_STATIC_CPI_ACCOUNTS {
        return Err(ProgramError::InvalidArgument);
    }

    let mut metas = [const { MaybeUninit::uninit() }; MAX_STATIC_CPI_ACCOUNTS];
    for (meta, account) in metas.iter_mut().zip(accounts) {
        meta.write(InstructionAccount::from(account));
    }
    // SAFETY: The loop wrote one meta for each account.
    let metas: &mut [InstructionAccount] =
        unsafe { from_raw_parts_mut(metas.as_mut_ptr().cast(), accounts.len()) };

    // Marks the accounts the authorities sign for. Only the authorities the
    // instruction names sign it: each costs the runtime a derivation.

    let mut signers = [const { MaybeUninit::uninit() }; MAX_SIGNERS];
    let mut num_signers = 0;
    for authority in authorities {
        let mut named = false;
        for (meta, account) in metas.iter_mut().zip(accounts) {
            if account.address() == &authority.address {
                meta.is_signer = true;
                named = true;
            }
        }
        if named {
            // Note: There are at most `MAX_SIGNERS` authorities.
            signers[num_signers].write(Signer::from(&authority.seeds));
            num_signers += 1;
        }
    }
    // SAFETY: The loop wrote the first `num_signers` signers.
    let signers: &[Signer] = unsafe { from_raw_parts(signers.as_ptr().cast(), num_signers) };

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
