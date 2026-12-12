//! A key and the account it controls, and the instructions that act as it.
//!
//! Everything here is built from the crate's lower-level functions, in the
//! one order that works.

use std::error::Error;

use solana_address::Address;
use solana_instruction::Instruction;

use crate::{
    advance_message, create_advance_instructions, create_initialize_instructions,
    create_passthrough_instruction, find_system_pda, find_vector_pda, signed_nonce, AdvanceSigner,
    PassthroughSigner,
};

/// Whatever stopped a key from signing, or a transaction from being built.
pub type SignError = Box<dyn Error + Send + Sync>;

/// A key that controls a vector account, whatever its verifier.
///
/// The SDK of each verifier makes one from a public key and a function that
/// signs bytes, so the code that uses it never depends on the scheme.
pub struct VectorSigner<'a> {
    /// The program that checks its signatures.
    pub verifier: Address,
    /// What the account is created with: the key, as its verifier reads it.
    pub identity: Vec<u8>,
    /// Length of the identity once its verifier has added to it: that of
    /// `identity`, for one that adds nothing.
    pub identity_len: usize,
    /// What the account stores next, for a key that rotates. Empty for one
    /// that never changes.
    pub next_key: Vec<u8>,
    /// Signs an advance's message, as the verifier checks it.
    #[allow(clippy::type_complexity)]
    pub sign: Box<dyn FnMut(&[u8; 32]) -> Result<Vec<u8>, SignError> + 'a>,
}

impl<'a> VectorSigner<'a> {
    /// A key that never changes, for a verifier that adds nothing to it.
    pub fn new(
        verifier: Address,
        identity: &[u8],
        sign: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, SignError> + 'a,
    ) -> Self {
        Self {
            verifier,
            identity: identity.to_vec(),
            identity_len: identity.len(),
            next_key: vec![],
            sign: Box::new(sign),
        }
    }

    /// The vector account: what holds the key, and signs for most programs.
    pub fn address(&self) -> Address {
        find_vector_pda(&self.verifier, &self.identity).0
    }

    /// Its system account, for what only an account of the System program can
    /// do: System transfers, or paying for new accounts.
    pub fn system_address(&self) -> Address {
        find_system_pda(&self.address()).0
    }

    /// Create the account, paid for by `payer`. One instruction for most
    /// verifiers. For one that adds to the key, as many as it takes, in one
    /// transaction or several.
    pub fn initialize(&self, payer: &Address) -> Vec<Instruction> {
        create_initialize_instructions(payer, &self.verifier, &self.identity, self.identity_len)
    }

    /// Sign at `nonce`, the account's.
    pub fn at(&mut self, nonce: [u8; 32]) -> Approval<'_, 'a> {
        Approval {
            signer: self,
            nonce,
            nonce_account: None,
        }
    }
}

/// One signer of a transaction, and the nonce it signs at.
pub struct Approval<'s, 'a> {
    pub signer: &'s mut VectorSigner<'a>,
    /// The vector account's own nonce.
    pub nonce: [u8; 32],
    /// The nonce account it signs over instead, if any, and that one's nonce.
    pub nonce_account: Option<(Address, [u8; 32])>,
}

/// What else a transaction holds. All of it is signed.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'i> {
    /// Instructions before the signatures, that no vector account signs.
    pub before: &'i [Instruction],
    /// Instructions after the accounts have acted, that none of them signs.
    pub after: &'i [Instruction],
    /// The last slot the transaction may land in. `None` never expires: a
    /// transaction that fails can then be sent again by anyone.
    pub valid_until: Option<u64>,
}

/// A signed transaction's instructions.
#[derive(Clone, Debug)]
pub struct Executed {
    /// All of them, in the order they were signed. Send them as they are.
    pub instructions: Vec<Instruction>,
    /// The nonce of every signer once the transaction lands, to sign the one
    /// after it at.
    pub next_nonce: [u8; 32],
}

/// Run `instructions` as the accounts of `signers`, in a transaction that
/// `fee_payer` pays for. Every key signs the whole of it.
///
/// An account signs each instruction that has its address, or its system
/// address, as a signer. With no instructions this only moves the nonces,
/// which cancels what was signed at them.
///
/// Keys that rotate sign last, so none is spent on a transaction that another
/// signer then refuses.
pub fn execute(
    signers: &mut [Approval],
    fee_payer: &Address,
    instructions: &[Instruction],
    options: &Options,
) -> Result<Executed, SignError> {
    if signers.is_empty() {
        return Err("a transaction needs at least one signer".into());
    }

    let acts = |address: &Address| {
        let mut metas = instructions.iter().flat_map(|ix| &ix.accounts);
        metas.any(|meta| meta.is_signer && &meta.pubkey == address)
    };
    let mut acting = vec![];
    for Approval { signer, .. } in signers.iter() {
        let (verifier, identity) = (&signer.verifier, &signer.identity);
        if acts(&signer.address()) {
            acting.push(PassthroughSigner::vector(verifier, identity));
        }
        if acts(&signer.system_address()) {
            acting.push(PassthroughSigner::system(verifier, identity));
        }
    }
    if acting.is_empty() && !instructions.is_empty() {
        return Err("no instruction has one of the accounts as a signer".into());
    }
    let mut post = vec![];
    if !instructions.is_empty() {
        post.push(create_passthrough_instruction(&acting, instructions));
    }
    post.extend_from_slice(options.after);

    let listed: Vec<_> = signers.iter().map(as_listed).collect();
    let message = advance_message(
        &listed,
        options.before,
        &post,
        Some(fee_payer),
        options.valid_until,
    );

    let mut signatures = vec![vec![]; signers.len()];
    for rotates in [false, true] {
        for (approval, signature) in signers.iter_mut().zip(&mut signatures) {
            if approval.signer.next_key.is_empty() != rotates {
                *signature = (approval.signer.sign)(&message)?;
            }
        }
    }

    let listed: Vec<_> = signers.iter().map(as_listed).collect();
    let signed: Vec<_> = listed
        .iter()
        .zip(&signatures)
        .map(|((signer, _), signature)| (*signer, &signature[..]))
        .collect();
    let mut all = options.before.to_vec();
    all.extend(create_advance_instructions(
        &message,
        &signed,
        options.valid_until,
    ));
    all.extend(post);
    Ok(Executed {
        instructions: all,
        next_nonce: message,
    })
}

/// A signer as the advance lists it, and the nonce its key signs over.
fn as_listed<'s>(approval: &'s Approval) -> (AdvanceSigner<'s>, [u8; 32]) {
    let signer = AdvanceSigner {
        verifier: &approval.signer.verifier,
        identity: &approval.signer.identity,
        nonce_account: approval.nonce_account.map(|(address, _)| address),
        next_key: &approval.signer.next_key,
    };
    let nonce = match &approval.nonce_account {
        Some((_, nonce)) => signed_nonce(nonce, &approval.nonce),
        None => approval.nonce,
    };
    (signer, nonce)
}
