use core::{
    mem::MaybeUninit,
    slice::{from_raw_parts, from_ref},
};

use pinocchio::{
    cpi::{invoke_signed_with_bounds, Seed, Signer, MAX_STATIC_CPI_ACCOUNTS},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::instructions::Instructions,
    AccountView, Address, ProgramResult,
};

use vector_signer::MAX_PASSTHROUGH_SIGNERS;

use crate::{
    instructions::{check_account_owner, is_account, top_level_only, Advance},
    state::{VectorAccount, VECTOR_SEED},
    VectorError,
};

/// # Passthrough
///
/// Run instructions with one or more vector accounts as their signers. This
/// is how an account moves funds, uses another program, or calls `Withdraw`,
/// `Close` and `CloseNonce` for itself.
///
/// Each signer signs as the vector account, or as its system PDA: the address
/// `[vector address, system_bump]` under this program, which the System
/// program owns. The system PDA is for what only a system account can do,
/// such as `Transfer`, and it stays the System program's: see [`invoke`].
///
/// A program it calls with a vector account signing gets the account's
/// signature, but cannot call back into this program: the runtime refuses a
/// call into a program already running. Only what this instruction calls
/// directly reaches `Withdraw`, `Close`, `CloseNonce` and `Migrate`.
///
/// Each account keeps the flags the transaction gives it: one writable in
/// any instruction of the transaction is writable in each one here, as it
/// is in the transaction's own instructions. Signer status is per address,
/// as for any signer: a duplicate of a signing account signs at every
/// position.
///
/// It checks no signature. It requires the transaction's first `Advance` to
/// come earlier and list every signer: `Advance` verified a signature from
/// each account it lists, over the whole transaction, this instruction
/// included. Only one `Advance` can succeed in a transaction, because each
/// one's digest would cover the other's signatures.
///
/// > Find the first `Advance`, and check it lists each signer
/// > Invoke each instruction, its accounts signing where its signers say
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
/// - for each instruction: num_accounts: u8, num_signers: u8, the index of
///   each account that signs (u8, in increasing order), data_len: u16, data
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
    pub const DISCRIMINATOR: &'a u8 = &(crate::VectorInstruction::Passthrough as u8);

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

        let mut headers = [const { MaybeUninit::uninit() }; MAX_PASSTHROUGH_SIGNERS];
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

        // Derives what each signer signs as.

        let mut authorities = [const { MaybeUninit::uninit() }; MAX_PASSTHROUGH_SIGNERS];
        let signers = self.signers.iter().zip(self.signs).zip(headers);
        let authorities = fill(
            &mut authorities,
            signers.map(|((signer, signs), header)| {
                let vector = signer.address();
                Ok(match signs {
                    // 0 - The vector account.
                    0 => Authority {
                        address: *vector,
                        system: false,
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
                            system: true,
                            seeds: [
                                Seed::from(&[]),
                                Seed::from(vector.as_ref()),
                                Seed::from(bump),
                            ],
                        }
                    }
                    _ => return Err(ProgramError::InvalidInstructionData),
                })
            }),
        )?;

        // Invokes each instruction.

        let Some((num_instructions, mut data)) = self.instructions.split_first() else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let mut accounts = self.remaining;
        for _ in 0..*num_instructions {
            let Some((&[num_accounts, num_signers], rest)) = data.split_first_chunk() else {
                return Err(ProgramError::InvalidInstructionData);
            };
            let Some((signers, rest)) = rest.split_at_checked(num_signers.into()) else {
                return Err(ProgramError::InvalidInstructionData);
            };
            let Some((len, rest)) = rest.split_first_chunk() else {
                return Err(ProgramError::InvalidInstructionData);
            };
            let data_len = u16::from_le_bytes(*len);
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

            invoke(
                program,
                instruction_accounts,
                signers,
                instruction_data,
                authorities,
            )?;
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
    /// Whether it is a system PDA, rather than a vector account.
    system: bool,
    seeds: [Seed<'a>; 3],
}

/// Invokes one instruction: at most `MAX_STATIC_CPI_ACCOUNTS` (64) accounts,
/// all on the stack. Account `i` signs if `signers` holds `i`, and only
/// then: an authority by this program's signature, any other account
/// by its own on the transaction.
///
/// Afterwards each address it signs as is what it may be: a system PDA the
/// System program's and empty, and a vector account a vector account, with
/// its header, or, closed, the System program's and empty. The System
/// program assigns a system account to any program, and gives one data, if
/// asked: an account of another program, or of this one without a header,
/// that no `Initialize` creates again, and one with data the System program
/// never pays from.
#[inline(never)]
fn invoke(
    program: &AccountView,
    accounts: &[AccountView],
    signers: &[u8],
    data: &[u8],
    authorities: &[Authority],
) -> ProgramResult {
    let named =
        |authority: &Authority, account: &AccountView| account.address() == &authority.address;

    let mut signing = signers.iter().peekable();
    let mut metas = [const { MaybeUninit::uninit() }; MAX_STATIC_CPI_ACCOUNTS];
    let metas = fill(
        &mut metas,
        accounts.iter().enumerate().map(|(index, account)| {
            let mut meta = InstructionAccount::from(account);
            meta.is_signer = signing.next_if(|&&i| usize::from(i) == index).is_some();
            Ok(meta)
        }),
    )?;
    // One pass takes every index only if they increase and each is an
    // account's: so the data has one encoding.
    if signing.next().is_some() {
        return Err(ProgramError::InvalidInstructionData);
    }
    // Only the authorities that sign it sign: each costs the runtime a
    // derivation.
    let mut seeds = [const { MaybeUninit::uninit() }; MAX_PASSTHROUGH_SIGNERS];
    let seeds = fill(
        &mut seeds,
        authorities
            .iter()
            .filter(|authority| {
                // Each index is an account's, as checked above.
                let mut signing = signers.iter().map(|&i| &accounts[usize::from(i)]);
                signing.any(|account| named(authority, account))
            })
            .map(|authority| Ok(Signer::from(&authority.seeds))),
    )?;

    call(
        &InstructionView {
            program_id: program.address(),
            accounts: metas,
            data,
        },
        accounts,
        seeds,
    )?;
    let moved = accounts.iter().any(|account| {
        let system = account.owned_by(&pinocchio_system::ID) && account.data_len() == 0;
        // Only this program writes its accounts' data: one it never wrote is
        // zeros, with no verifier.
        let vector = account.owned_by(&crate::ID) && {
            // SAFETY: Scoped immutable borrow, after the call. No other borrow
            // of account data is alive.
            let data = unsafe { account.borrow_unchecked() };
            VectorAccount::load_unchecked(data)
                .is_ok_and(|header| header.verifier != Address::default())
        };
        authorities.iter().any(|authority| {
            named(authority, account) && !(system || (vector && !authority.system))
        })
    });
    if moved {
        return Err(ProgramError::IllegalOwner);
    }
    Ok(())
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

/// Writes `items` to the front of `buffer` and returns what was written.
fn fill<T>(
    buffer: &mut [MaybeUninit<T>],
    items: impl Iterator<Item = Result<T, ProgramError>>,
) -> Result<&[T], ProgramError> {
    let mut len = 0;
    for item in items {
        let Some(slot) = buffer.get_mut(len) else {
            return Err(ProgramError::InvalidArgument);
        };
        slot.write(item?);
        len += 1;
    }
    // SAFETY: The loop wrote the first `len` slots.
    Ok(unsafe { from_raw_parts(buffer.as_ptr().cast(), len) })
}
