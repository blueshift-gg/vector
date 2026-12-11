//! Instruction builders for every scheme. Each scheme's own helpers, such as
//! `create_initialize_ed25519`, are in the `vector-adapter` crate.

/// The most an account grows in one instruction.
pub use pinocchio::account::MAX_PERMITTED_DATA_INCREASE;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::scheme::{
    expiry, find_system_pda, find_vector_pda, Scheme, VectorAccount, ADVANCE_DISCRIMINATOR,
    CLOSE_DISCRIMINATOR, INITIALIZE_DISCRIMINATOR, INITIALIZE_NONCE_DISCRIMINATOR,
    INSTRUCTIONS_SYSVAR_ID, MAX_PASSTHROUGH_SIGNERS, PASSTHROUGH_DISCRIMINATOR, PROGRAM_ID,
    SYSTEM_PROGRAM_ID, WITHDRAW_DISCRIMINATOR,
};

/// Build an `initialize` instruction for `identity`: the key the account is
/// created with, as its verifier reads it.
///
/// Accounts: `[payer, vector_pda, system_program]`. The program creates the
/// account through the System program, so it has to be passed.
///
/// Data: `[INITIALIZE_DISCRIMINATOR, ...verifier, ...identity]`.
pub fn create_initialize_instruction(
    payer: &Address,
    scheme: &Scheme,
    identity: &[u8],
) -> Instruction {
    let (vector, _bump) = find_vector_pda(scheme, identity);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(vector, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data: [
            &[INITIALIZE_DISCRIMINATOR],
            scheme.verifier.as_ref(),
            identity,
        ]
        .concat(),
    }
}

/// Build the `initialize` instructions for an `identity` too long for a
/// transaction, which is the data of `source`, an account its verifier
/// filled. An account grows by 10,240 bytes an instruction, so this is the
/// same instruction as many times as that takes, for one transaction.
///
/// Accounts: `[payer, vector_pda, system_program, source]`.
///
/// Data: `[INITIALIZE_DISCRIMINATOR, ...verifier]`.
pub fn create_initialize_from_instructions(
    payer: &Address,
    scheme: &Scheme,
    identity: &[u8],
    source: &Address,
) -> Vec<Instruction> {
    let mut initialize = create_initialize_instruction(payer, scheme, &[]);
    initialize.accounts[1].pubkey = find_vector_pda(scheme, identity).0;
    initialize
        .accounts
        .push(AccountMeta::new_readonly(*source, false));
    let len = VectorAccount::HEADER_LEN + identity.len();
    vec![initialize; len.div_ceil(MAX_PERMITTED_DATA_INCREASE)]
}

/// One signer of an `advance`: its account, the nonce account it signs
/// over if not its own nonce, and for a scheme whose key rotates (Winternitz,
/// XMSS), the key that signs next.
#[derive(Clone, Copy, Debug)]
pub struct AdvanceSigner<'a> {
    pub scheme: &'a Scheme,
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
    pub fn new(scheme: &'a Scheme, identity: &'a [u8]) -> Self {
        Self {
            scheme,
            identity,
            nonce_account: None,
            next_key: &[],
        }
    }
}

/// One signer of an advance with its signature, over
/// [`signed`](crate::signed) of its [`signer_digest`](crate::signer_digest).
pub type Signed<'a> = (AdvanceSigner<'a>, &'a [u8]);

/// Build the instructions of an advance by one signer, whose key never
/// changes: its `Verify`, then the `advance`. Put them together, in this
/// order, after the transaction's `pre_instructions`. The advance moves the
/// nonce; pair it with [`create_passthrough_instruction`] to act.
/// `message` and the digest that `signature` is over are
/// [`advance_vector_digest`](crate::advance_vector_digest)'s, made with the
/// same `valid_until`.
pub fn create_advance_instructions(
    scheme: &Scheme,
    identity: &[u8],
    message: &[u8; 32],
    signature: &[u8],
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let signer = AdvanceSigner::new(scheme, identity);
    create_multi_advance_instructions(expiry(valid_until), message, &[(signer, signature)])
}

/// [`create_advance_instructions`] for an account whose key changes
/// (Winternitz, XMSS): `next_key` is what it stores next, and the signature
/// covers it (see [`rotating_advance_vector_digest`](crate::rotating_advance_vector_digest)).
/// Persist that signer before authorizing these instructions.
pub fn create_rotating_advance_instructions(
    scheme: &Scheme,
    identity: &[u8],
    next_key: &[u8],
    message: &[u8; 32],
    signature: &[u8],
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let signer = AdvanceSigner {
        next_key,
        ..AdvanceSigner::new(scheme, identity)
    };
    create_multi_advance_instructions(expiry(valid_until), message, &[(signer, signature)])
}

/// Build the instructions of an advance by several signers: the `Verify` of
/// each, in order, then the `advance`. Every signer signs its own
/// [`signer_digest`](crate::signer_digest) of the one `message`, their
/// [`advance_message`](crate::advance_message).
///
/// `valid_until` is the last slot the transaction may land in, for every
/// signer: after it, `Advance` fails with `VectorError::Expired`. The message
/// covers it, so no one can extend it without every signer signing again.
/// [`NEVER_EXPIRES`] for none.
pub fn create_multi_advance_instructions(
    valid_until: u64,
    message: &[u8; 32],
    signed: &[Signed],
) -> Vec<Instruction> {
    let signers: Vec<AdvanceSigner> = signed.iter().map(|(signer, _)| *signer).collect();
    signed
        .iter()
        .map(|(signer, signature)| create_verify_instruction(signer, message, signature))
        .chain([create_advance_instruction(valid_until, &signers)])
        .collect()
}

/// Build one signer's `Verify`: its verifier checks `signature` there, over
/// the signer's digest of `message`.
///
/// Accounts, read-only: `[vector_pda, message, nonce_account?]`. The
/// message is an address only: no account is there. Data: `[0]`, or
/// `[1, ...next_key]`, then the signature.
pub fn create_verify_instruction(
    signer: &AdvanceSigner,
    message: &[u8; 32],
    signature: &[u8],
) -> Instruction {
    let (vector, _) = find_vector_pda(signer.scheme, signer.identity);
    let accounts = [
        Some(vector),
        Some(Address::from(*message)),
        signer.nonce_account,
    ];
    let mut data = vec![!signer.next_key.is_empty() as u8];
    data.extend_from_slice(signer.next_key);
    data.extend_from_slice(signature);
    Instruction {
        program_id: signer.scheme.verifier,
        accounts: accounts
            .into_iter()
            .flatten()
            .map(|account| AccountMeta::new_readonly(account, false))
            .collect(),
        data,
    }
}

/// Build the `advance` itself. It goes right after the `Verify` of each of
/// `signers`, in order: [`create_multi_advance_instructions`] builds both.
///
/// Accounts: `[{vector_pda(writable), nonce_account(writable)?}...,
/// instructions_sysvar]`. Data: `[ADVANCE_DISCRIMINATOR, valid_until]`.
pub fn create_advance_instruction(valid_until: u64, signers: &[AdvanceSigner]) -> Instruction {
    let mut accounts = Vec::with_capacity(signers.len() + 1);
    for signer in signers {
        let (vector, _) = find_vector_pda(signer.scheme, signer.identity);
        accounts.push(AccountMeta::new(vector, false));
        if let Some(nonce_account) = signer.nonce_account {
            accounts.push(AccountMeta::new(nonce_account, false));
        }
    }
    accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR_ID, false));
    let mut data = vec![ADVANCE_DISCRIMINATOR];
    data.extend_from_slice(&valid_until.to_le_bytes());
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
    pub scheme: &'a Scheme,
    /// The key the account was created with.
    pub identity: &'a [u8],
    /// Sign as the account's system PDA instead of the account.
    pub system: bool,
}

impl<'a> PassthroughSigner<'a> {
    /// The vector account signs.
    pub fn vector(scheme: &'a Scheme, identity: &'a [u8]) -> Self {
        Self {
            scheme,
            identity,
            system: false,
        }
    }

    /// The account's system PDA signs.
    pub fn system(scheme: &'a Scheme, identity: &'a [u8]) -> Self {
        Self {
            scheme,
            identity,
            system: true,
        }
    }
}

/// Build a `passthrough` instruction: run `instructions` as the vector
/// account, which signs each of them. It needs an `advance` listing the same
/// account earlier in the transaction ([`create_advance_instructions`]). That
/// advance's signature covers the whole transaction, this instruction
/// included, so there is no second signature here.
pub fn create_passthrough_instruction(
    scheme: &Scheme,
    identity: &[u8],
    instructions: &[Instruction],
) -> Instruction {
    create_multi_passthrough_instruction(
        &[PassthroughSigner::vector(scheme, identity)],
        instructions,
    )
}

/// [`create_passthrough_instruction`], signing as the account's system PDA
/// instead of the account.
pub fn create_system_passthrough_instruction(
    scheme: &Scheme,
    identity: &[u8],
    instructions: &[Instruction],
) -> Instruction {
    create_multi_passthrough_instruction(
        &[PassthroughSigner::system(scheme, identity)],
        instructions,
    )
}

/// Build a `passthrough` for several signers, each a vector account or its
/// system PDA. The transaction's first `advance` must come earlier and list
/// every one of the accounts.
///
/// Accounts: `[instructions_sysvar, vector_pda..., sub_ix_program,
/// ...sub_ix accounts...]` repeated per sub-instruction.
/// Data: `[PASSTHROUGH_DISCRIMINATOR, num_signers(u8), system(u8)...,
/// num_ixs(u8), {num_accounts(u8), data_len(u16 LE), data}...]`.
pub fn create_multi_passthrough_instruction(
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
    let mut data = vec![PASSTHROUGH_DISCRIMINATOR, signers.len() as u8];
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
/// `[INITIALIZE_NONCE_DISCRIMINATOR]`.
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
        data: vec![INITIALIZE_NONCE_DISCRIMINATOR],
    }
}

/// Build a `close` instruction to run inside a
/// [`create_passthrough_instruction`]. On its own it fails: only a
/// passthrough makes the vector account a signer.
pub fn create_close_subinstruction(
    scheme: &Scheme,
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
        data: vec![CLOSE_DISCRIMINATOR],
    }
}

/// [`create_close_subinstruction`] for one of the vector's nonce accounts:
/// its lamports go to `close_to`, and it is removed.
pub fn create_close_nonce_subinstruction(
    scheme: &Scheme,
    identity: &[u8],
    nonce_account: &Address,
    close_to: &Address,
) -> Instruction {
    let mut close = create_close_subinstruction(scheme, identity, close_to);
    close.accounts.push(AccountMeta::new(*nonce_account, false));
    close
}

/// Build a `withdraw` instruction to run inside a
/// [`create_passthrough_instruction`], like [`create_close_subinstruction`].
pub fn create_withdraw_subinstruction(
    scheme: &Scheme,
    identity: &[u8],
    receiver: &Address,
    lamports: u64,
) -> Instruction {
    let (vector_pda, _bump) = find_vector_pda(scheme, identity);
    let mut data = Vec::with_capacity(1 + 8);
    data.push(WITHDRAW_DISCRIMINATOR);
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
