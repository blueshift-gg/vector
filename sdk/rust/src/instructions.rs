//! Instruction builders, for an account of any verifier.

/// The most an account grows in one instruction.
pub use pinocchio::account::MAX_PERMITTED_DATA_INCREASE;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use solana_vector_verifier::EXPAND_LEN;

use crate::{
    address::{find_system_pda, find_vector_pda, INSTRUCTIONS_SYSVAR_ID, SYSTEM_PROGRAM_ID},
    message::advance_message,
    VectorAccount, VectorInstruction, ID, MAX_PASSTHROUGH_SIGNERS, NEVER_EXPIRES,
};

/// Build an `initialize` instruction for `identity`: the key the account is
/// created with, as its verifier reads it. The program asks the verifier
/// what follows the key: nothing, for most. For one that adds to it, see
/// [`create_initialize_instructions`].
///
/// Accounts: `[payer, vector_pda, system_program, verifier]`. The program
/// creates the account through the System program, so it has to be passed.
///
/// Data: `[VectorInstruction::Initialize, ...identity]`.
pub fn create_initialize_instruction(
    payer: &Address,
    verifier: &Address,
    identity: &[u8],
) -> Instruction {
    let (vector, _bump) = find_vector_pda(verifier, identity);
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(vector, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(*verifier, false),
        ],
        data: [&[VectorInstruction::Initialize as u8], identity].concat(),
    }
}

/// Build the `initialize` instructions of an account whose verifier adds to
/// its key: the first with the key, then as many without it as the account
/// takes to hold `identity_len` bytes, the key and all the verifier adds.
/// They fit one transaction or several, and anyone can send the later ones.
///
/// `identity_len` is the verifier's to say. It returns [`EXPAND_LEN`] bytes
/// a call, but for the last.
pub fn create_initialize_instructions(
    payer: &Address,
    verifier: &Address,
    key: &[u8],
    identity_len: usize,
) -> Vec<Instruction> {
    let first = create_initialize_instruction(payer, verifier, key);
    let mut later = first.clone();
    later.data.truncate(1);

    // `Initialize` appends what the verifier returns, a whole `EXPAND_LEN`
    // at a time, while the account can still grow by one, and an account
    // grows by `MAX_PERMITTED_DATA_INCREASE` bytes an instruction.
    let whole = VectorAccount::HEADER_LEN + identity_len;
    let mut len = VectorAccount::HEADER_LEN + key.len();
    let mut limit = MAX_PERMITTED_DATA_INCREASE;
    let mut instructions = vec![first];
    loop {
        while len + EXPAND_LEN <= limit {
            if len == whole {
                return instructions;
            }
            len = whole.min(len + EXPAND_LEN);
        }
        limit = len + MAX_PERMITTED_DATA_INCREASE;
        instructions.push(later.clone());
    }
}

/// One signer of an `advance`: its account, the nonce account it signs
/// over if not its own nonce, and for a verifier whose key rotates, the key
/// that signs next.
#[derive(Clone, Copy, Debug)]
pub struct AdvanceSigner<'a> {
    pub verifier: &'a Address,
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
    pub fn new(verifier: &'a Address, identity: &'a [u8]) -> Self {
        Self {
            verifier,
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
            let (vector, _) = find_vector_pda(signer.verifier, signer.identity);
            Instruction {
                program_id: *signer.verifier,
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
/// the signer's verifier checks it: most are over
/// [`signed`](crate::signed) of it. Put any passthrough among `pre_instructions` or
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
/// instructions_sysvar]`. Data: `[VectorInstruction::Advance, valid_until]`, a
/// slot (u64 LE), `u64::MAX` for none.
pub(crate) fn advance_instruction(
    signers: &[AdvanceSigner],
    valid_until: Option<u64>,
) -> Instruction {
    let mut accounts = Vec::with_capacity(signers.len() + 1);
    for signer in signers {
        let (vector, _) = find_vector_pda(signer.verifier, signer.identity);
        accounts.push(AccountMeta::new(vector, false));
        if let Some(nonce_account) = signer.nonce_account {
            accounts.push(AccountMeta::new(nonce_account, false));
        }
    }
    accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR_ID, false));
    let mut data = vec![VectorInstruction::Advance as u8];
    data.extend_from_slice(&valid_until.unwrap_or(NEVER_EXPIRES).to_le_bytes());
    Instruction {
        program_id: ID,
        accounts,
        data,
    }
}

/// Who a passthrough signs as: a vector account, or its system PDA
/// ([`find_system_pda`]) for what only a system account can do, such as a
/// System `Transfer`.
#[derive(Clone, Copy, Debug)]
pub struct PassthroughSigner<'a> {
    pub verifier: &'a Address,
    /// The key the account was created with.
    pub identity: &'a [u8],
    /// Sign as the account's system PDA instead of the account.
    pub system: bool,
}

impl<'a> PassthroughSigner<'a> {
    /// The vector account signs.
    pub fn vector(verifier: &'a Address, identity: &'a [u8]) -> Self {
        Self {
            verifier,
            identity,
            system: false,
        }
    }

    /// The account's system PDA signs.
    pub fn system(verifier: &'a Address, identity: &'a [u8]) -> Self {
        Self {
            verifier,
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
/// Data: `[VectorInstruction::Passthrough, num_signers(u8), system(u8)...,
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
    let mut data = vec![VectorInstruction::Passthrough as u8, signers.len() as u8];
    let mut addresses = Vec::with_capacity(signers.len());
    for signer in signers {
        let (vector, _) = find_vector_pda(signer.verifier, signer.identity);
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
        program_id: ID,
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
/// `[VectorInstruction::InitializeNonce]`.
pub fn create_initialize_nonce_instruction(
    nonce_account: &Address,
    vector: &Address,
) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(*nonce_account, true),
            AccountMeta::new_readonly(*vector, false),
        ],
        data: vec![VectorInstruction::InitializeNonce as u8],
    }
}

/// Build a `close` instruction to run inside a
/// [`create_passthrough_instruction`]. On its own it fails: only a
/// passthrough makes the vector account a signer.
pub fn create_close_subinstruction(
    verifier: &Address,
    identity: &[u8],
    close_to: &Address,
) -> Instruction {
    let (vector_pda, _bump) = find_vector_pda(verifier, identity);
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(vector_pda, false),
            AccountMeta::new(*close_to, false),
        ],
        data: vec![VectorInstruction::Close as u8],
    }
}

/// Build a `close_nonce` instruction to run inside a
/// [`create_passthrough_instruction`], like [`create_close_subinstruction`]:
/// the lamports of one of the vector's nonce accounts go to `close_to`, and
/// it is removed.
pub fn create_close_nonce_subinstruction(
    verifier: &Address,
    identity: &[u8],
    nonce_account: &Address,
    close_to: &Address,
) -> Instruction {
    let (vector_pda, _bump) = find_vector_pda(verifier, identity);
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new_readonly(vector_pda, false),
            AccountMeta::new(*nonce_account, false),
            AccountMeta::new(*close_to, false),
        ],
        data: vec![VectorInstruction::CloseNonce as u8],
    }
}

/// Build a `withdraw` instruction to run inside a
/// [`create_passthrough_instruction`], like [`create_close_subinstruction`].
pub fn create_withdraw_subinstruction(
    verifier: &Address,
    identity: &[u8],
    receiver: &Address,
    lamports: u64,
) -> Instruction {
    let (vector_pda, _bump) = find_vector_pda(verifier, identity);
    let mut data = Vec::with_capacity(1 + 8);
    data.push(VectorInstruction::Withdraw as u8);
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(vector_pda, false),
            AccountMeta::new(*receiver, false),
        ],
        data,
    }
}
