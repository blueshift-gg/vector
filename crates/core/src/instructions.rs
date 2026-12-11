//! Instruction builders for every scheme.

/// The most an account grows in one instruction.
pub use pinocchio::account::MAX_PERMITTED_DATA_INCREASE;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use vector::{Advance, Close, CloseNonce, Initialize, InitializeNonce, Passthrough, Withdraw};

use crate::{
    message::advance_message,
    scheme::{
        find_system_pda, find_vector_pda, INSTRUCTIONS_SYSVAR_ID, MAX_PASSTHROUGH_SIGNERS,
        PROGRAM_ID, SYSTEM_PROGRAM_ID,
    },
};

/// Build an `initialize` instruction for `identity`: the key the account is
/// created with, as its verifier reads it. The program asks the verifier
/// what follows the key: nothing, for every scheme but ML-DSA-44, which
/// takes several calls
/// ([`create_initialize_mldsa44`](crate::create_initialize_mldsa44)).
///
/// Accounts: `[payer, vector_pda, system_program, verifier]`. The program
/// creates the account through the System program, so it has to be passed.
///
/// Data: `[Initialize::DISCRIMINATOR, ...identity]`.
pub fn create_initialize_instruction(
    payer: &Address,
    scheme: &Address,
    identity: &[u8],
) -> Instruction {
    let (vector, _bump) = find_vector_pda(scheme, identity);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(vector, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(*scheme, false),
        ],
        data: [&[*Initialize::DISCRIMINATOR], identity].concat(),
    }
}

/// One signer of an `advance`: its account, the nonce account it signs
/// over if not its own nonce, and for a scheme whose key rotates (Winternitz,
/// XMSS), the key that signs next.
#[derive(Clone, Copy, Debug)]
pub struct AdvanceSigner<'a> {
    pub scheme: &'a Address,
    /// The identity the account was created with.
    pub identity: &'a [u8],
    /// A nonce account of the vector, whose nonce this
    /// signature is over and moves; `None` for the account's own nonce.
    pub nonce_account: Option<Address>,
    /// What the account stores next; empty for a key that never changes.
    pub next_key: &'a [u8],
}

impl<'a> AdvanceSigner<'a> {
    /// A signer whose key never changes.
    pub fn new(scheme: &'a Address, identity: &'a [u8]) -> Self {
        Self {
            scheme,
            identity,
            nonce_account: None,
            next_key: &[],
        }
    }
}

/// One signer of an advance with its signature, over
/// [`signed`](crate::signed) of the advance's message.
pub type Signed<'a> = (AdvanceSigner<'a>, &'a [u8]);

/// Build the instructions of an advance: the `Verify` of each signer, in
/// order, then the `advance`. Put them together, in this order, after the
/// transaction's `pre_instructions`. Every signer signs the one `message`,
/// their [`advance_message`](crate::advance_message). The advance moves the
/// nonces to it; pair it with [`create_passthrough_instruction`] to act.
///
/// `valid_until` is the last slot the transaction may land in, for every
/// signer: after it, `Advance` fails with `VectorError::Expired`. The message
/// covers it, so no one can extend it without every signer signing again.
/// `None` for no expiry.
///
/// A `Verify`'s accounts, read-only: `[vector_pda, message]`. The message
/// is an address only: no account is there. Its data: `[0]`, or
/// `[1, ...next_key]`, then the signature.
pub fn create_advance_instructions(
    message: &[u8; 32],
    signed: &[Signed],
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let signers: Vec<AdvanceSigner> = signed.iter().map(|(signer, _)| *signer).collect();
    signed
        .iter()
        .map(|(signer, signature)| {
            let (vector, _) = find_vector_pda(signer.scheme, signer.identity);
            Instruction {
                program_id: *signer.scheme,
                accounts: vec![
                    AccountMeta::new_readonly(vector, false),
                    AccountMeta::new_readonly(Address::from(*message), false),
                ],
                data: [&verify_data(signer), *signature].concat(),
            }
        })
        .chain([advance_instruction(&signers, valid_until)])
        .collect()
}

/// Sign an advance with one key: its `Verify`, then the advance, to put
/// together after `pre_instructions`. `sign` signs the advance's message, as
/// the signer's scheme does: `sign_message_ed25519` and the like, or the
/// caller's own signer. Put any passthrough among `pre_instructions` or
/// `post_instructions`, so the signature covers it. Pass `fee_payer` when it
/// is also an account of one of those instructions. `valid_until` is the last
/// slot it may land in; `None` for no expiry.
///
/// For several signers, sign their one [`advance_message`] and build the
/// advance with [`create_advance_instructions`].
pub fn sign_advance_instructions<S: AsRef<[u8]>>(
    signer: AdvanceSigner,
    nonce: &[u8; 32],
    sign: impl FnOnce(&[u8; 32]) -> S,
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let message = advance_message(
        &[(signer, *nonce)],
        pre_instructions,
        post_instructions,
        fee_payer,
        valid_until,
    );
    let signature = sign(&message);
    create_advance_instructions(&message, &[(signer, signature.as_ref())], valid_until)
}

/// What a signer's `Verify` holds before its signature, which the message
/// covers: whether a next key follows, and that key.
pub(crate) fn verify_data(signer: &AdvanceSigner) -> Vec<u8> {
    let mut data = vec![!signer.next_key.is_empty() as u8];
    data.extend_from_slice(signer.next_key);
    data
}

/// The `advance` itself, which the message covers.
///
/// Accounts: `[{vector_pda(writable), nonce_account(writable)?}...,
/// instructions_sysvar]`. Data: `[Advance::DISCRIMINATOR, valid_until]`, a
/// slot (u64 LE), `u64::MAX` for none.
pub(crate) fn advance_instruction(
    signers: &[AdvanceSigner],
    valid_until: Option<u64>,
) -> Instruction {
    let mut accounts = Vec::with_capacity(signers.len() + 1);
    for signer in signers {
        let (vector, _) = find_vector_pda(signer.scheme, signer.identity);
        accounts.push(AccountMeta::new(vector, false));
        if let Some(nonce_account) = signer.nonce_account {
            accounts.push(AccountMeta::new(nonce_account, false));
        }
    }
    accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR_ID, false));
    let mut data = vec![*Advance::DISCRIMINATOR];
    data.extend_from_slice(&valid_until.unwrap_or(vector::NEVER_EXPIRES).to_le_bytes());
    Instruction {
        program_id: PROGRAM_ID,
        accounts,
        data,
    }
}

/// Who a passthrough signs as: a vector account, or its system PDA
/// ([`find_system_pda`]) for what only a system account can do, such as a
/// System `Transfer`.
#[derive(Clone, Copy, Debug)]
pub struct PassthroughSigner<'a> {
    pub scheme: &'a Address,
    /// The key the account was created with.
    pub identity: &'a [u8],
    /// Sign as the account's system PDA instead of the account.
    pub system: bool,
}

impl<'a> PassthroughSigner<'a> {
    /// The vector account signs.
    pub fn vector(scheme: &'a Address, identity: &'a [u8]) -> Self {
        Self {
            scheme,
            identity,
            system: false,
        }
    }

    /// The account's system PDA signs.
    pub fn system(scheme: &'a Address, identity: &'a [u8]) -> Self {
        Self {
            scheme,
            identity,
            system: true,
        }
    }
}

/// Build a `passthrough` instruction: run `instructions` as `signers`, each
/// a vector account or its system PDA, which sign each of them. The
/// transaction's first `advance` must come earlier and list every one of
/// the accounts ([`create_advance_instructions`]). That advance's signatures
/// cover the whole transaction, this instruction included, so there is no
/// second signature here.
///
/// Accounts: `[instructions_sysvar, vector_pda..., sub_ix_program,
/// ...sub_ix accounts...]` repeated per sub-instruction.
/// Data: `[Passthrough::DISCRIMINATOR, num_signers(u8), system(u8)...,
/// num_ixs(u8), {num_accounts(u8), data_len(u16 LE), data}...]`.
pub fn create_passthrough_instruction(
    signers: &[PassthroughSigner],
    instructions: &[Instruction],
) -> Instruction {
    assert!(
        signers.len() <= MAX_PASSTHROUGH_SIGNERS,
        "too many signers (max {MAX_PASSTHROUGH_SIGNERS})",
    );
    assert!(
        instructions.len() <= u8::MAX as usize,
        "too many sub-instructions (max {})",
        u8::MAX,
    );

    let mut accounts = vec![AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR_ID, false)];
    let mut data = vec![*Passthrough::DISCRIMINATOR, signers.len() as u8];
    let mut addresses = Vec::with_capacity(signers.len());
    for signer in signers {
        let (vector, _) = find_vector_pda(signer.scheme, signer.identity);
        accounts.push(AccountMeta::new_readonly(vector, false));
        data.push(signer.system as u8);
        addresses.push(if signer.system {
            find_system_pda(&vector).0
        } else {
            vector
        });
    }

    for ix in instructions {
        accounts.push(AccountMeta::new_readonly(ix.program_id, false));
        accounts.extend(ix.accounts.iter().cloned().map(|mut meta| {
            // The program gives the signers their signature during CPI.
            meta.is_signer &= !addresses.contains(&meta.pubkey);
            meta
        }));
    }

    data.push(instructions.len() as u8);
    for ix in instructions {
        assert!(
            ix.accounts.len() <= u8::MAX as usize,
            "sub-instruction has too many accounts (max {})",
            u8::MAX,
        );
        assert!(
            ix.data.len() <= u16::MAX as usize,
            "sub-instruction data is too long (max {} bytes)",
            u16::MAX,
        );
        data.push(ix.accounts.len() as u8);
        data.extend_from_slice(&(ix.data.len() as u16).to_le_bytes());
        data.extend_from_slice(&ix.data);
    }

    Instruction {
        program_id: PROGRAM_ID,
        accounts,
        data,
    }
}

/// Build an `initialize_nonce` instruction: make `nonce_account` a nonce
/// account of `vector`. It signs from the next slot.
/// Put it after the System `create_account` that creates the account,
/// assigned to the program with [`NonceAccount::LEN`](crate::NonceAccount)
/// bytes; the nonce account signs both.
///
/// Accounts: `[nonce_account(signer, writable), vector]`. Data:
/// `[InitializeNonce::DISCRIMINATOR]`.
pub fn create_initialize_nonce_instruction(
    nonce_account: &Address,
    vector: &Address,
) -> Instruction {
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*nonce_account, true),
            AccountMeta::new_readonly(*vector, false),
        ],
        data: vec![*InitializeNonce::DISCRIMINATOR],
    }
}

/// Build a `close` instruction to run inside a
/// [`create_passthrough_instruction`]. On its own it fails: only a
/// passthrough makes the vector account a signer.
pub fn create_close_subinstruction(
    scheme: &Address,
    identity: &[u8],
    close_to: &Address,
) -> Instruction {
    let (vector_pda, _bump) = find_vector_pda(scheme, identity);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(vector_pda, false),
            AccountMeta::new(*close_to, false),
        ],
        data: vec![*Close::DISCRIMINATOR],
    }
}

/// Build a `close_nonce` instruction to run inside a
/// [`create_passthrough_instruction`], like [`create_close_subinstruction`]:
/// the lamports of one of the vector's nonce accounts go to `close_to`, and
/// it is removed.
pub fn create_close_nonce_subinstruction(
    scheme: &Address,
    identity: &[u8],
    nonce_account: &Address,
    close_to: &Address,
) -> Instruction {
    let (vector_pda, _bump) = find_vector_pda(scheme, identity);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(vector_pda, false),
            AccountMeta::new(*nonce_account, false),
            AccountMeta::new(*close_to, false),
        ],
        data: vec![*CloseNonce::DISCRIMINATOR],
    }
}

/// Build a `withdraw` instruction to run inside a
/// [`create_passthrough_instruction`], like [`create_close_subinstruction`].
pub fn create_withdraw_subinstruction(
    scheme: &Address,
    identity: &[u8],
    receiver: &Address,
    lamports: u64,
) -> Instruction {
    let (vector_pda, _bump) = find_vector_pda(scheme, identity);
    let mut data = Vec::with_capacity(1 + 8);
    data.push(*Withdraw::DISCRIMINATOR);
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(vector_pda, false),
            AccountMeta::new(*receiver, false),
        ],
        data,
    }
}
