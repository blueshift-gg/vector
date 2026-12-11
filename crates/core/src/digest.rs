//! What a vector account signs: a digest of the transaction, which the
//! program recomputes from the instructions sysvar.

use std::collections::HashMap;

use sha2::{Digest as Sha2Digest, Sha256};
use solana_address::Address;
use solana_instruction::{BorrowedAccountMeta, BorrowedInstruction, Instruction};
use solana_instructions_sysvar::construct_instructions_data;

use crate::instructions::{create_advance_instruction, AdvanceSigner};
use crate::scheme::{expiry, find_vector_pda, Scheme};

/// Set each account's flags to what the runtime writes in the instructions
/// sysvar: signer or writable if any instruction says so, and the fee payer
/// always both.
fn promote_to_message_flags(instructions: &mut [Instruction], fee_payer: Option<&Address>) {
    let mut flags: HashMap<Address, (bool, bool)> = HashMap::new();
    if let Some(payer) = fee_payer {
        flags.insert(*payer, (true, true));
    }
    for ix in instructions.iter() {
        for meta in &ix.accounts {
            let entry = flags.entry(meta.pubkey).or_insert((false, false));
            entry.0 |= meta.is_signer;
            entry.1 |= meta.is_writable;
        }
    }
    for ix in instructions.iter_mut() {
        for meta in &mut ix.accounts {
            let (is_signer, is_writable) = flags[&meta.pubkey];
            meta.is_signer = is_signer;
            meta.is_writable = is_writable;
        }
    }
}

/// The message every signer of one advance approves: the SHA-256 of every
/// instruction of the transaction as the instructions sysvar holds them,
/// without the `Verify`s, which carry the signatures, and then the index of
/// the advance. The advance's `valid_until` is in it, so every signature
/// covers the one expiry.
///
/// `signers` are the advance's, in order. Their `Verify`s and the advance go
/// after `pre_instructions`
/// ([`create_multi_advance_instructions`](crate::create_multi_advance_instructions)).
/// A passthrough is one of the pre or post instructions, so the message
/// covers it.
///
/// `fee_payer` is as in [`advance_vector_digest`].
pub fn advance_message(
    valid_until: u64,
    signers: &[AdvanceSigner],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
) -> [u8; 32] {
    // A `Verify` lists its accounts read-only, so leaving them out changes
    // no flag.
    let mut all: Vec<Instruction> = pre_instructions.to_vec();
    all.push(create_advance_instruction(valid_until, signers));
    all.extend_from_slice(post_instructions);
    promote_to_message_flags(&mut all, fee_payer);

    let borrowed: Vec<BorrowedInstruction> = all
        .iter()
        .map(|ix| BorrowedInstruction {
            program_id: &ix.program_id,
            accounts: ix
                .accounts
                .iter()
                .map(|meta| BorrowedAccountMeta {
                    pubkey: &meta.pubkey,
                    is_signer: meta.is_signer,
                    is_writable: meta.is_writable,
                })
                .collect(),
            data: &ix.data,
        })
        .collect();
    let buffer = construct_instructions_data(&borrowed);

    // The sysvar is the number of instructions and where each starts (u16
    // each), the instructions, and the index of the executing one (u16).
    let instructions = &buffer[2 + 2 * all.len()..buffer.len() - 2];
    let advance_index = (pre_instructions.len() + signers.len()) as u16;

    let mut hasher = Sha256::new();
    hasher.update(instructions);
    hasher.update(advance_index.to_le_bytes());
    hasher.finalize().into()
}

/// What one signer's signature is over, and the account's next nonce:
/// `SHA256(message || nonce || vector || next_key)`, with
/// `nonce` the vector's own or, over a nonce account,
/// [`signed_nonce`](crate::signed_nonce), `message` from [`advance_message`],
/// `vector` the signer's account address, and `next_key` its
/// [`AdvanceSigner`]'s. The key signs [`signed`](crate::signed) of it:
/// `"vector:" || digest`.
pub fn signer_digest(
    message: &[u8; 32],
    nonce: &[u8; 32],
    vector: &Address,
    next_key: &[u8],
) -> [u8; 32] {
    let next_key = (!next_key.is_empty()).then_some(next_key);
    vector_verifier::digest(message, nonce, vector.as_array(), next_key)
}

/// The [`advance_message`] of an advance with one signer, whose key never
/// changes, and then its [`signer_digest`]: the message goes in the
/// instructions, and the key signs the digest. (For any other advance,
/// build the [`AdvanceSigner`]s and use those two.)
///
/// `valid_until` is the last slot the transaction may land in; `None` for
/// no expiry. The advance must be built with the same one.
///
/// Pass `fee_payer` when it is also an account of one of the instructions:
/// the runtime then marks it a writable signer there, and the digest covers
/// that flag.
pub fn advance_vector_digest(
    scheme: &Scheme,
    nonce: &[u8; 32],
    identity: &[u8],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    valid_until: Option<u64>,
) -> ([u8; 32], [u8; 32]) {
    rotating_advance_vector_digest(
        scheme,
        nonce,
        identity,
        &[],
        pre_instructions,
        post_instructions,
        fee_payer,
        valid_until,
    )
}

/// [`advance_vector_digest`] for an account whose key changes
/// (Winternitz, XMSS). `next_key` is what its verifier has it store next: the
/// next Winternitz key, or the XMSS key and the lowest leaf that may sign
/// next. `identity` stays the one the account was created with.
// One argument more than clippy's limit: each is a part of what is signed.
#[allow(clippy::too_many_arguments)]
pub fn rotating_advance_vector_digest(
    scheme: &Scheme,
    nonce: &[u8; 32],
    identity: &[u8],
    next_key: &[u8],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    valid_until: Option<u64>,
) -> ([u8; 32], [u8; 32]) {
    let signer = AdvanceSigner {
        next_key,
        ..AdvanceSigner::new(scheme, identity)
    };
    let message = advance_message(
        expiry(valid_until),
        &[signer],
        pre_instructions,
        post_instructions,
        fee_payer,
    );
    let vector = find_vector_pda(scheme, identity).0;
    (message, signer_digest(&message, nonce, &vector, next_key))
}

/// The message and digest of an advance with nothing around it. Landing that advance only
/// moves the nonce, which cancels everything signed against the old one. It
/// and its `Verify` must be the only instructions of their transaction.
pub fn revocation_digest(
    scheme: &Scheme,
    nonce: &[u8; 32],
    identity: &[u8],
    valid_until: Option<u64>,
) -> ([u8; 32], [u8; 32]) {
    advance_vector_digest(scheme, nonce, identity, &[], &[], None, valid_until)
}
