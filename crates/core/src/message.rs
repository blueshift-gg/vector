//! What a vector account signs: the message of the transaction, which the
//! program recomputes from the instructions sysvar and the signers' nonces.

use std::collections::HashMap;

use sha2::{Digest as Sha2Digest, Sha256};
use solana_address::Address;
use solana_instruction::{BorrowedAccountMeta, BorrowedInstruction, Instruction};
use solana_instructions_sysvar::construct_instructions_data;

use crate::instructions::{advance_instruction, verify_data, AdvanceSigner};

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

/// The message every signer of one advance signs, and the next nonce of
/// each: the SHA-256 of every instruction of the transaction as the
/// instructions sysvar holds them, without the `Verify`s, which carry the
/// signatures, and of the index of the advance; and then, hashed in for
/// each signer in order, its nonce and its next key:
///
/// ```text
/// message = SHA256(instructions || advance index)
/// message = SHA256(message || nonce || 0, or 1 || next_key)   for each signer
/// ```
///
/// A key signs [`signed`](crate::signed) of it: `"vector:" || message`.
///
/// `signers` are the advance's, in order, each with the nonce it signs
/// over: its account's own, or over a nonce account,
/// [`signed_nonce`](crate::signed_nonce). Their `Verify`s and the advance go
/// after `pre_instructions`
/// ([`create_advance_instructions`](crate::create_advance_instructions)).
/// A passthrough is one of the pre or post instructions, so the message
/// covers it.
///
/// `valid_until` is the last slot the transaction may land in; `None` for
/// no expiry. It is the advance's data, so every signature covers the one
/// expiry: build the advance with the same one.
///
/// Pass `fee_payer` when it is also an account of one of the instructions:
/// the runtime then marks it a writable signer there, and the message
/// covers that flag.
pub fn advance_message(
    valid_until: Option<u64>,
    signers: &[(AdvanceSigner, [u8; 32])],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
) -> [u8; 32] {
    let listed: Vec<AdvanceSigner> = signers.iter().map(|(signer, _)| *signer).collect();
    // A `Verify` lists its accounts read-only, so leaving them out changes
    // no flag.
    let mut all: Vec<Instruction> = pre_instructions.to_vec();
    all.push(advance_instruction(valid_until, &listed));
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

    let transaction = Sha256::new()
        .chain_update(instructions)
        .chain_update(advance_index.to_le_bytes())
        .finalize();
    signers
        .iter()
        .fold(transaction.into(), |message: [u8; 32], (signer, nonce)| {
            Sha256::new()
                .chain_update(message)
                .chain_update(nonce)
                .chain_update(verify_data(signer))
                .finalize()
                .into()
        })
}
