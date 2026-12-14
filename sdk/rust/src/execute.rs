//! A transaction that vector accounts sign.
//!
//! In order: any instructions before, a `Verify` for each signer, the
//! `Advance`, a `Passthrough` of what the accounts do, any instructions
//! after. Every key signs all of it, as one 32-byte digest:
//!
//! ```text
//! transaction = SHA256(the instructions sysvar, but each Verify's digest and signature)
//! digest      = SHA256(transaction || nonce)   folded over each signer's nonce
//! ```
//!
//! A `Verify` names the digest and carries a signature over it, so neither
//! can be in what is hashed ([`vector_interface::signed_parts`]). The
//! digest becomes the next nonce of every signer.

use std::collections::HashMap;

use sha2::{Digest, Sha256};
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, BorrowedAccountMeta, BorrowedInstruction, Instruction};
use solana_instructions_sysvar::construct_instructions_data;

use vector_interface::signed_parts;

use crate::{SignError, VectorInstruction, VectorSigner, ID, MAX_PASSTHROUGH_SIGNERS};

const INSTRUCTIONS_SYSVAR: Address = address!("Sysvar1nstructions1111111111111111111111111");

/// Most accounts of one instruction that `Passthrough` runs: what pinocchio
/// lays out on the stack (`MAX_STATIC_CPI_ACCOUNTS`).
const MAX_ACCOUNTS: usize = pinocchio::cpi::MAX_STATIC_CPI_ACCOUNTS;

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

/// A transaction that waits for its signatures.
#[derive(Clone, Debug)]
pub struct Prepared {
    /// What every key signs ([`VectorSigner::sign`]), and the nonce of every
    /// signer once the transaction lands.
    pub digest: [u8; 32],
    before: Vec<Instruction>,
    /// Each signer's, without its signature.
    verifies: Vec<Instruction>,
    after: Vec<Instruction>,
}

impl Prepared {
    /// The transaction's instructions, in the order they were signed: send
    /// them as they are. `signatures` are the signers', in their order.
    pub fn finish(self, signatures: &[impl AsRef<[u8]>]) -> Result<Vec<Instruction>, SignError> {
        let Self {
            before,
            mut verifies,
            after,
            ..
        } = self;
        if signatures.len() != verifies.len() {
            return Err("a transaction needs one signature of each signer".into());
        }
        // The digest covers each signature's length: `Advance` refuses one of
        // another length than its signer said.
        for (verify, signature) in verifies.iter_mut().zip(signatures) {
            verify.data.extend_from_slice(signature.as_ref());
        }
        Ok([before, verifies, after].concat())
    }
}

/// A signed transaction.
#[derive(Clone, Debug)]
pub struct Executed {
    /// All of its instructions, in the order they were signed. Send them as
    /// they are.
    pub instructions: Vec<Instruction>,
    /// The nonce of every signer once it lands, to sign the one after it at.
    pub next_nonce: [u8; 32],
}

/// Run `instructions` as the accounts of `signers`, in a transaction that
/// `fee_payer` pays for. Every key signs the whole of it.
///
/// An account signs each instruction that has its address, or its system
/// address, as a signer. With no instructions this only moves the nonces,
/// which cancels what was signed at them.
///
/// Nothing is signed unless all of it checks out. Keys that rotate sign last,
/// so none is spent on a transaction that another signer then refuses.
pub fn execute(
    signers: &mut [Approval],
    fee_payer: &Address,
    instructions: &[Instruction],
    options: &Options,
) -> Result<Executed, SignError> {
    let prepared = prepare(signers, fee_payer, instructions, options)?;
    let next_nonce = prepared.digest;
    let mut signatures = vec![vec![]; signers.len()];
    for rotates in [false, true] {
        for (Approval { signer, .. }, signature) in signers.iter_mut().zip(&mut signatures) {
            if signer.next_key.is_empty() != rotates {
                *signature = signer.sign(&next_nonce)?;
            }
        }
    }
    Ok(Executed {
        instructions: prepared.finish(&signatures)?,
        next_nonce,
    })
}

/// [`execute`] without the signing, for keys that are not all here. Everyone
/// prepares the same transaction, and signs its digest; whoever has all the
/// signatures finishes it. A key that is elsewhere is a [`VectorSigner`]
/// whose function is never called.
pub fn prepare(
    signers: &[Approval],
    fee_payer: &Address,
    instructions: &[Instruction],
    options: &Options,
) -> Result<Prepared, SignError> {
    if signers.is_empty() {
        return Err("a transaction needs at least one signer".into());
    }
    if signers.len() > MAX_PASSTHROUGH_SIGNERS {
        return Err(format!("over {MAX_PASSTHROUGH_SIGNERS} accounts sign").into());
    }
    for (i, approval) in signers.iter().enumerate() {
        let address = approval.signer.address();
        if signers[..i].iter().any(|s| s.signer.address() == address) {
            return Err(format!("{address} is listed twice: it signs a transaction once").into());
        }
        let over = approval
            .nonce_account
            .map_or(approval.nonce, |(_, nonce)| nonce);
        if approval.nonce == [0; 32] || over == [0; 32] {
            return Err(format!("{address} has no nonce: an account is not finished").into());
        }
    }

    // The advance: each vector account and its nonce account, if it signs
    // over one, and then the sysvar. Its data is the expiry, `u64::MAX` for
    // none.
    let mut accounts = vec![];
    for approval in signers {
        accounts.push(AccountMeta::new(approval.signer.address(), false));
        accounts.extend(
            approval
                .nonce_account
                .map(|(address, _)| AccountMeta::new(address, false)),
        );
    }
    accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false));
    let valid_until = options.valid_until.unwrap_or(u64::MAX);
    let mut after = vec![Instruction {
        program_id: ID,
        accounts,
        data: [
            &[VectorInstruction::Advance as u8][..],
            &valid_until.to_le_bytes(),
        ]
        .concat(),
    }];
    if !instructions.is_empty() {
        after.push(passthrough(signers, instructions)?);
    }
    after.extend_from_slice(options.after);

    // Each `Verify`, before the digest and the signature are known: neither is
    // hashed (see `signed_parts`), so zeros stand in for them. Its data is whether a next key follows, that key, and then
    // the signature, whose length is hashed.
    let mut verifies = vec![];
    for Approval { signer, .. } in signers {
        let rotates = !signer.next_key.is_empty();
        let verify = Instruction {
            program_id: signer.verifier,
            accounts: vec![
                AccountMeta::new_readonly(signer.address(), false),
                AccountMeta::new_readonly(Address::default(), false),
            ],
            data: [
                &[rotates as u8][..],
                &signer.next_key,
                &vec![0; signer.signature_len],
            ]
            .concat(),
        };
        verifies.push(verify);
    }

    // The runtime writes each account's flags as the whole transaction has
    // them: signer or writable if any instruction says so, and the fee payer
    // always both. The digest has neither: only the `Verify`s name it.
    let first = options.before.len();
    let index = first + signers.len();
    let instructions: Vec<&Instruction> = (options.before.iter())
        .chain(&verifies)
        .chain(&after)
        .collect();
    let mut flags = HashMap::from([(*fee_payer, (true, true))]);
    for meta in instructions.iter().flat_map(|ix| &ix.accounts) {
        let (is_signer, is_writable) = flags.entry(meta.pubkey).or_default();
        *is_signer |= meta.is_signer;
        *is_writable |= meta.is_writable;
    }
    let borrowed: Vec<BorrowedInstruction> = (instructions.iter().enumerate())
        .map(|(i, ix)| {
            let verify = (first..index).contains(&i);
            let accounts = ix.accounts.iter().enumerate().map(|(j, meta)| {
                let (is_signer, is_writable) = match verify && j == 1 {
                    true => (false, false),
                    false => flags[&meta.pubkey],
                };
                BorrowedAccountMeta {
                    pubkey: &meta.pubkey,
                    is_signer,
                    is_writable,
                }
            });
            BorrowedInstruction {
                program_id: &ix.program_id,
                accounts: accounts.collect(),
                data: &ix.data,
            }
        })
        .collect();
    // The sysvar is the number of instructions and where each starts (u16
    // each), the instructions, and the index of the running one (u16): the
    // `Advance`.
    let mut sysvar = construct_instructions_data(&borrowed);
    let len = sysvar.len();
    sysvar[len - 2..].copy_from_slice(&(index as u16).to_le_bytes());
    let start = |i: usize| usize::from(u16::from_le_bytes([sysvar[2 + 2 * i], sysvar[3 + 2 * i]]));
    let mut hash = Sha256::new().chain_update(&sysvar[..start(first)]);
    for (i, Approval { signer, .. }) in (first..index).zip(signers) {
        let verify = &sysvar[start(i)..start(i + 1)];
        let Some(parts) = signed_parts(verify, signer.signature_len) else {
            return Err("a Verify is not as the instructions sysvar holds one".into());
        };
        parts.iter().for_each(|part| hash.update(part));
    }
    let transaction: [u8; 32] = hash.chain_update(&sysvar[start(index)..]).finalize().into();

    let digest = signers.iter().fold(transaction, |digest, approval| {
        // Over a nonce account, a key signs its nonce and the vector's own, so
        // moving the vector's cancels what was signed over any of them.
        let nonce = match &approval.nonce_account {
            Some((_, nonce)) => Sha256::digest([*nonce, approval.nonce].concat()).into(),
            None => approval.nonce,
        };
        Sha256::new()
            .chain_update(digest)
            .chain_update(nonce)
            .finalize()
            .into()
    });

    // The digest is an address, with no account there: every `Verify` names
    // it, and the transaction holds it once. The signature comes in `finish`.
    for (verify, Approval { signer, .. }) in verifies.iter_mut().zip(signers) {
        verify.accounts[1].pubkey = digest.into();
        verify
            .data
            .truncate(verify.data.len() - signer.signature_len);
    }
    Ok(Prepared {
        digest,
        before: options.before.to_vec(),
        verifies,
        after,
    })
}

/// The `Passthrough` that runs `instructions`, as each of the signers' vector
/// and system accounts that sign one of them.
///
/// Accounts: `[instructions sysvar, vector..., {program, accounts...}...]`.
/// Data: `[VectorInstruction::Passthrough, signers (u8), system (u8)...,
/// instructions (u8), {accounts (u8), signer mask (u64 LE), data length
/// (u16 LE), data}...]`. Bit `i` of the mask: account `i` signs.
fn passthrough(
    signers: &[Approval],
    instructions: &[Instruction],
) -> Result<Instruction, SignError> {
    let acting: Vec<(Address, Address)> = signers
        .iter()
        .map(|Approval { signer, .. }| (signer.address(), signer.system_address()))
        .flat_map(|(vector, system)| [(vector, vector), (vector, system)])
        .filter(|(_, signs_as)| {
            let mut metas = instructions.iter().flat_map(|ix| &ix.accounts);
            metas.any(|meta| meta.is_signer && &meta.pubkey == signs_as)
        })
        .collect();
    if acting.is_empty() {
        return Err("no instruction has one of the accounts as a signer".into());
    }
    if acting.len() > MAX_PASSTHROUGH_SIGNERS {
        return Err(
            format!("over {MAX_PASSTHROUGH_SIGNERS} accounts sign the instructions").into(),
        );
    }
    let count = u8::try_from(instructions.len()).map_err(|_| "over 255 instructions")?;

    let mut accounts = vec![AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false)];
    let mut data = vec![VectorInstruction::Passthrough as u8, acting.len() as u8];
    for (vector, signs_as) in &acting {
        accounts.push(AccountMeta::new_readonly(*vector, false));
        data.push((vector != signs_as) as u8);
    }
    data.push(count);
    for ix in instructions {
        if ix.accounts.len() > MAX_ACCOUNTS {
            return Err(format!("an instruction has over {MAX_ACCOUNTS} accounts").into());
        }
        let len = u16::try_from(ix.data.len()).map_err(|_| "an instruction has over 64 KB")?;
        accounts.push(AccountMeta::new_readonly(ix.program_id, false));
        accounts.extend(ix.accounts.iter().cloned().map(|mut meta| {
            // The program gives the accounts their signature as it calls.
            meta.is_signer &= !acting.iter().any(|(_, signs_as)| signs_as == &meta.pubkey);
            meta
        }));
        let signer_mask = (ix.accounts.iter().enumerate()).fold(0u64, |mask, (i, meta)| {
            mask | u64::from(meta.is_signer) << i
        });
        data.push(ix.accounts.len() as u8);
        data.extend_from_slice(&signer_mask.to_le_bytes());
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&ix.data);
    }
    Ok(Instruction {
        program_id: ID,
        accounts,
        data,
    })
}
