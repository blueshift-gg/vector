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
//! can be in what is hashed ([`vector_interface::digest_parts`]). The
//! digest becomes the next nonce of every signer.
//!
//! A V1 transaction's limits (compute, heap, loaded data, priority fee) are
//! not instructions, so no key signs them: whoever sends it sets them, and a
//! program the accounts call can see the compute left.

use std::{collections::HashMap, sync::Arc};

use sha2::{Digest, Sha256};
use solana_address::{address, Address};
use solana_hash::Hash;
use solana_instruction::{AccountMeta, BorrowedAccountMeta, BorrowedInstruction, Instruction};
use solana_instructions_sysvar::construct_instructions_data;
use solana_message::v1::{
    Message, TransactionConfig, MAX_ADDRESSES, MAX_HEAP_SIZE, MAX_INSTRUCTIONS, MAX_SIGNATURES,
    MAX_TRANSACTION_SIZE, SIGNATURE_SIZE,
};

use vector_interface::{digest_parts, split_verify};

use crate::{
    key::{Signs, SYSTEM_PROGRAM},
    Approval, SignError, Signing, VectorInstruction, ID, MAX_PASSTHROUGH_SIGNERS,
};

const INSTRUCTIONS_SYSVAR: Address = address!("Sysvar1nstructions1111111111111111111111111");
const BPF_LOADER_UPGRADEABLE: Address = address!("BPFLoaderUpgradeab1e11111111111111111111111");

/// The accounts the runtime never write-locks: the sysvars and builtin
/// programs of `RESERVED_ACCOUNTS` in agave-reserved-account-keys 4.3.2, every
/// one of them active: `fixtures/reserved.json`, which the tests check.
const RESERVED: [Address; 31] = [
    address!("AddressLookupTab1e1111111111111111111111111"),
    address!("BPFLoader2111111111111111111111111111111111"),
    address!("BPFLoader1111111111111111111111111111111111"),
    BPF_LOADER_UPGRADEABLE,
    address!("ComputeBudget111111111111111111111111111111"),
    address!("Config1111111111111111111111111111111111111"),
    address!("Ed25519SigVerify111111111111111111111111111"),
    address!("Feature111111111111111111111111111111111111"),
    address!("LoaderV411111111111111111111111111111111111"),
    address!("KeccakSecp256k11111111111111111111111111111"),
    address!("Secp256r1SigVerify1111111111111111111111111"),
    address!("StakeConfig11111111111111111111111111111111"),
    address!("Stake11111111111111111111111111111111111111"),
    SYSTEM_PROGRAM,
    address!("Vote111111111111111111111111111111111111111"),
    address!("ZkE1Gama1Proof11111111111111111111111111111"),
    address!("ZkTokenProof1111111111111111111111111111111"),
    address!("SysvarC1ock11111111111111111111111111111111"),
    address!("SysvarEpochRewards1111111111111111111111111"),
    address!("SysvarEpochSchedu1e111111111111111111111111"),
    address!("SysvarFees111111111111111111111111111111111"),
    INSTRUCTIONS_SYSVAR,
    address!("SysvarLastRestartS1ot1111111111111111111111"),
    address!("SysvarRecentB1ockHashes11111111111111111111"),
    address!("SysvarRent111111111111111111111111111111111"),
    address!("SysvarRewards111111111111111111111111111111"),
    address!("SysvarS1otHashes111111111111111111111111111"),
    address!("SysvarS1otHistory11111111111111111111111111"),
    address!("SysvarStakeHistory1111111111111111111111111"),
    address!("NativeLoader1111111111111111111111111111111"),
    address!("Sysvar1111111111111111111111111111111111111"),
];

/// Most accounts of one instruction that `Passthrough` runs: what pinocchio
/// lays out on the stack (`MAX_STATIC_CPI_ACCOUNTS`).
const MAX_ACCOUNTS: usize = pinocchio::cpi::MAX_STATIC_CPI_ACCOUNTS;

/// What else a transaction holds. All of it is signed.
#[derive(Clone, Copy, Debug)]
pub struct Options<'i> {
    /// Instructions before the signatures, that no vector account signs.
    pub before: &'i [Instruction],
    /// Instructions after the accounts have acted, that none of them signs.
    pub after: &'i [Instruction],
    /// The last slot the transaction may land in: `valid_until` (the `rpc`
    /// feature) reads the current slot and adds [`DEFAULT_VALID_SLOTS`], or
    /// the slots asked. `u64::MAX` never expires: a transaction that fails
    /// can then be sent again by anyone.
    ///
    /// One that expires unsent costs a key that changes the signature it made
    /// (XMSS: one leaf), whoever withheld it. A key that signs only once must
    /// not use a finite expiry.
    pub valid_until: u64,
}

/// Slots a transaction stays valid for by default: about two minutes, longer
/// than the 150 a blockhash lasts.
pub const DEFAULT_VALID_SLOTS: u64 = 300;

/// An expiry: the current slot, read through `rpc`, plus `slots`
/// ([`DEFAULT_VALID_SLOTS`] by default). Past `u64::MAX`, it never expires.
#[cfg(feature = "rpc")]
pub async fn valid_until(
    rpc: &solana_rpc_client::nonblocking::rpc_client::RpcClient,
    slots: u64,
) -> Result<u64, SignError> {
    Ok(rpc.get_slot().await?.saturating_add(slots))
}

/// A transaction that waits for its signatures.
#[derive(Clone)]
pub struct Prepared {
    /// What every key signs, and the nonce of every signer once the
    /// transaction lands.
    pub digest: [u8; 32],
    /// What each signer's private key signs ([`Key::message`](crate::Key)),
    /// in the signers' order.
    pub messages: Vec<Vec<u8>>,
    keys: Vec<Arc<dyn Signs + Send + Sync>>,
    /// Each signer's update, as its key's `encode` reads it.
    updates: Vec<Vec<u8>>,
    before: Vec<Instruction>,
    /// Each signer's, without its signature.
    verifies: Vec<Instruction>,
    after: Vec<Instruction>,
}

impl Prepared {
    /// The transaction's instructions, in the order they were signed: send
    /// them as they are. `signatures` are the signers' private keys', of
    /// [`messages`](Self::messages), in their order.
    pub fn finish(self, signatures: &[impl AsRef<[u8]>]) -> Result<Vec<Instruction>, SignError> {
        if signatures.len() != self.verifies.len() {
            return Err("a transaction needs one signature of each signer".into());
        }
        let encoded = (signatures.iter().enumerate())
            .map(|(i, signature)| self.encode(i, signature.as_ref().to_vec()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(self.assemble(encoded))
    }

    /// Signer `i`'s signature as its `Verify` carries it. The digest covers
    /// its length: `Advance` refuses one of another length.
    fn encode(&self, i: usize, signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
        let key = &self.keys[i];
        let encoded = key.encode(&self.updates[i], signature)?;
        if encoded.len() != key.signature_len() {
            return Err(format!(
                "signature {i} is {} bytes as its verifier reads it, not {}",
                encoded.len(),
                key.signature_len()
            )
            .into());
        }
        Ok(encoded)
    }

    fn assemble(self, signatures: Vec<Vec<u8>>) -> Vec<Instruction> {
        let Self {
            before,
            mut verifies,
            after,
            ..
        } = self;
        for (verify, signature) in verifies.iter_mut().zip(signatures) {
            verify.data.extend_from_slice(&signature);
        }
        [before, verifies, after].concat()
    }
}

/// A signed transaction.
#[derive(Clone, Debug)]
pub struct Executed {
    /// All of its instructions, in the order they were signed. Send them as
    /// they are.
    pub instructions: Vec<Instruction>,
    /// What every key's message covers. An `Advance` moves each vector
    /// account it lists over its own nonce to it, unless a later instruction
    /// of the transaction changes the account again (a `Migrate`, a close);
    /// one over a nonce account moves that one instead.
    pub digest: [u8; 32],
}

/// Run `instructions` as the accounts of `signers`, in a transaction that
/// `fee_payer` pays for. Every key signs the whole of it.
///
/// An account signs each instruction that has its address, or its system
/// address, as a signer. With no instructions this only moves the nonces,
/// which cancels what was signed at them.
///
/// Nothing is signed unless all of it checks out, and each signature is
/// checked as it comes. Keys that rotate sign last, so a one-time key is not
/// spent on a transaction that a key that never changes then refuses.
/// Another one-time key here, or a signer of the transaction itself, signs
/// after it: one that refuses, never answers, or answers with a signature
/// that does not check out, still spends it (XMSS: one leaf). Sign with a
/// key that changes only beside co-signers you trust to finish.
pub fn execute(
    signers: &mut [Signing],
    fee_payer: &Address,
    instructions: &[Instruction],
    options: &Options,
) -> Result<Executed, SignError> {
    let approvals: Vec<&Approval> = signers.iter().map(|signing| &signing.approval).collect();
    let prepared = prepare_all(&approvals, fee_payer, instructions, options)?;
    let mut signatures = vec![vec![]; signers.len()];
    for rotating in [false, true] {
        for (i, signing) in signers.iter_mut().enumerate() {
            if signing.approval.updates().is_empty() != rotating {
                signatures[i] = prepared.encode(i, (signing.sign)(&prepared.messages[i])?)?;
            }
        }
    }
    let digest = prepared.digest;
    Ok(Executed {
        instructions: prepared.assemble(signatures),
        digest,
    })
}

/// [`execute`] with nothing to run: it only moves the signers' nonces, so
/// whatever was signed at them can no longer land.
pub fn cancel(
    signers: &mut [Signing],
    fee_payer: &Address,
    options: &Options,
) -> Result<Executed, SignError> {
    execute(signers, fee_payer, &[], options)
}

/// [`execute`] without the signing, for keys that are not all here. Everyone
/// prepares the same transaction, and each key signs its message; whoever has
/// all the signatures finishes it.
///
/// It refuses a transaction that would not fit in a V1 transaction, with
/// every signature and every limit in it, before anything is signed.
pub fn prepare(
    signers: &[Approval],
    fee_payer: &Address,
    instructions: &[Instruction],
    options: &Options,
) -> Result<Prepared, SignError> {
    let approvals: Vec<&Approval> = signers.iter().collect();
    prepare_all(&approvals, fee_payer, instructions, options)
}

fn prepare_all(
    signers: &[&Approval],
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
    // Each account once: a vector signs a transaction once, and a nonce account
    // moves one vector's nonce, so the `Advance` refuses one listed for two or
    // as another signer's vector.
    let mut listed = vec![];
    for approval in signers {
        let address = approval.address;
        if let Err(error) = &approval.update {
            return Err(format!("{address}: {error}").into());
        }
        if let Err(error) = &approval.updates {
            return Err(format!("{address}: {error}").into());
        }
        verify_head(approval).map_err(|error| format!("{address}: {error}"))?;
        for account in std::iter::once(address).chain(approval.nonce_account.map(|(a, _)| a)) {
            if listed.contains(&account) {
                return Err(
                    format!("{account} is listed twice: it signs a transaction once").into(),
                );
            }
            listed.push(account);
        }
        let over = approval
            .nonce_account
            .map_or(approval.nonce, |(_, nonce)| nonce);
        if approval.nonce == [0; 32] || over == [0; 32] {
            return Err(format!("{address} has no nonce: an account is not finished").into());
        }
    }

    // No key signs a transaction for an address off the curve: the fee
    // payer, a signer of `before` or `after`, or one of `instructions` that is
    // not an acting vector's. A vector or system address signs only in the
    // `Passthrough`.
    let acting = |address: &Address| {
        signers
            .iter()
            .any(|a| &a.address == address || &a.system_address == address)
    };
    let outer = signing(options.before).chain(signing(options.after));
    for address in std::iter::once(fee_payer).chain(outer.clone()) {
        if acting(address) {
            return Err(format!(
                "{address} is a vector account's: it signs only what the accounts run, in the Passthrough"
            )
            .into());
        }
    }
    let inner = signing(instructions).filter(|address| !acting(address));
    for address in std::iter::once(fee_payer).chain(outer).chain(inner) {
        if !address.is_on_curve() {
            return Err(
                format!("{address} is off the curve: no key signs a transaction for it").into(),
            );
        }
    }

    // The advance: each vector account and its nonce account, if it signs
    // over one, and then the sysvar. Its data is the expiry, `u64::MAX` for
    // none.
    let mut accounts = vec![];
    for approval in signers {
        accounts.push(AccountMeta::new(approval.address, false));
        accounts.extend(
            approval
                .nonce_account
                .map(|(address, _)| AccountMeta::new(address, false)),
        );
    }
    accounts.push(AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false));
    let valid_until = options.valid_until;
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
    // hashed (see `digest_parts`), so zeros stand in for them. The update
    // and the signature's length are hashed.
    let heads = signers
        .iter()
        .map(|approval| verify_head(approval))
        .collect::<Result<Vec<_>, _>>()?;
    let mut verifies: Vec<Instruction> = signers
        .iter()
        .zip(&heads)
        .map(|(approval, head)| Instruction {
            program_id: approval.key.verifier(),
            accounts: [
                vec![
                    AccountMeta::new_readonly(approval.address, false),
                    AccountMeta::new_readonly(Address::default(), false),
                ],
                approval.key.verify_accounts(),
            ]
            .concat(),
            data: [&head[..], &vec![0; approval.key.signature_len()]].concat(),
        })
        .collect();
    let state_lens: Vec<u16> = signers.iter().map(|a| a.key.state_len()).collect();

    // The runtime writes each account's flags as the whole transaction has
    // them: signer or writable if any instruction says so, and the fee payer
    // always both. The digest has neither: only the `Verify`s name it.
    let first = options.before.len();
    let index = first + signers.len();
    let instructions: Vec<&Instruction> = (options.before.iter())
        .chain(&verifies)
        .chain(&after)
        .collect();
    // The runtime makes each program the transaction runs read-only, whatever
    // an instruction asks, unless the upgradeable loader is in it: the digest
    // would cover a flag the sysvar never has. It makes the sysvars and
    // builtins read-only too.
    let programs: Vec<&Address> = instructions.iter().map(|ix| &ix.program_id).collect();
    let metas = || instructions.iter().flat_map(|ix| &ix.accounts);
    let loaded = programs.contains(&&BPF_LOADER_UPGRADEABLE)
        || metas().any(|meta| meta.pubkey == BPF_LOADER_UPGRADEABLE);
    for address in metas()
        .filter(|meta| meta.is_writable)
        .map(|meta| meta.pubkey)
    {
        if RESERVED.contains(&address) {
            return Err(format!(
                "{address} is a sysvar or a builtin program: it is never writable"
            )
            .into());
        }
        if !loaded && programs.contains(&&address) {
            return Err(format!(
                "{address} is a program the transaction runs, without the upgradeable loader: it is never writable"
            )
            .into());
        }
    }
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
    // Each account is 33 bytes here and 1 in the transaction: a transaction
    // that fits can still start an instruction past what a u16 holds.
    let mut sysvar = construct_instructions_data(&borrowed)
        .map_err(|_| "an instruction starts past 64 KiB of the instructions sysvar")?;
    let len = sysvar.len();
    sysvar[len - 2..].copy_from_slice(&(index as u16).to_le_bytes());
    let mut parts = vec![&[][..]; 1 + 3 * verifies.len()];
    if digest_parts(&sysvar, first..index, &state_lens, &mut parts).is_none() {
        return Err("a Verify is not as the instructions sysvar holds one".into());
    }
    let transaction: [u8; 32] = parts
        .iter()
        .fold(Sha256::new(), |hash, part| hash.chain_update(part))
        .finalize()
        .into();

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
    // it, and the transaction holds it once.
    for verify in &mut verifies {
        verify.accounts[1].pubkey = digest.into();
    }
    let size = v1_size(fee_payer, &[options.before, &verifies, &after].concat())?;
    if size > MAX_TRANSACTION_SIZE {
        return Err(format!(
            "the transaction is {size} bytes, over the {MAX_TRANSACTION_SIZE} of a V1 transaction"
        )
        .into());
    }
    // The signature comes in `finish`.
    for (verify, head) in verifies.iter_mut().zip(&heads) {
        verify.data.truncate(head.len());
    }
    Ok(Prepared {
        digest,
        messages: signers.iter().map(|a| a.key.message(&digest)).collect(),
        keys: signers.iter().map(|a| a.key.clone()).collect(),
        updates: signers.iter().map(|a| a.update().to_vec()).collect(),
        before: options.before.to_vec(),
        verifies,
        after,
    })
}

/// A `Verify`'s data before its signature: nothing for a key that never
/// changes, and for another its updates, as [`split_verify`] reads them:
/// their number (u8), then each one's offset (u16 LE), length (u16 LE) and
/// bytes. An error for updates [`split_verify`] refuses: past the key's
/// `state_len`, out of order or over each other, or any for a key with no
/// state.
fn verify_head(approval: &Approval) -> Result<Vec<u8>, SignError> {
    let updates = approval.updates();
    let state_len = approval.key.state_len();
    if state_len == 0 {
        if !updates.is_empty() {
            return Err("a key that never changes takes no update".into());
        }
        return Ok(vec![]);
    }
    let Ok(count) = u8::try_from(updates.len()) else {
        return Err("over 255 updates".into());
    };
    let mut head = vec![count];
    for (offset, bytes) in updates {
        let Ok(len) = u16::try_from(bytes.len()) else {
            return Err("an update over u16::MAX bytes".into());
        };
        head.extend(offset.to_le_bytes());
        head.extend(len.to_le_bytes());
        head.extend(bytes);
    }
    if split_verify(&head, state_len).is_none() {
        return Err(format!(
            "updates past the key's state_len of {state_len}, out of order or over each other"
        )
        .into());
    }
    Ok(head)
}

/// The `Passthrough` that runs `instructions`, as each of the signers' vector
/// and system accounts that sign one of them.
///
/// Accounts: `[instructions sysvar, vector..., {program, accounts...}...]`.
/// Data: `[VectorInstruction::Passthrough, signers (u8), system (u8)...,
/// instructions (u8), {accounts (u8), signers (u8), the index of each
/// account that signs (u8, increasing)..., data length (u16 LE), data}...]`.
fn passthrough(
    signers: &[&Approval],
    instructions: &[Instruction],
) -> Result<Instruction, SignError> {
    let acting: Vec<(Address, Address)> = signers
        .iter()
        .map(|approval| (approval.address, approval.system_address))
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
        let len = u16::try_from(ix.data.len()).map_err(|_| "an instruction has over 64 KiB")?;
        accounts.push(AccountMeta::new_readonly(ix.program_id, false));
        accounts.extend(ix.accounts.iter().cloned().map(|mut meta| {
            // The program gives the accounts their signature as it calls.
            meta.is_signer &= !acting.iter().any(|(_, signs_as)| signs_as == &meta.pubkey);
            meta
        }));
        let signing = (0..).zip(&ix.accounts).filter(|(_, meta)| meta.is_signer);
        let signing: Vec<u8> = signing.map(|(i, _)| i).collect();
        data.extend([ix.accounts.len() as u8, signing.len() as u8]);
        data.extend(signing);
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&ix.data);
    }
    Ok(Instruction {
        program_id: ID,
        accounts,
        data,
    })
}

/// The addresses `ixs` ask to sign.
fn signing(ixs: &[Instruction]) -> impl Iterator<Item = &Address> + Clone {
    ixs.iter()
        .flat_map(|ix| &ix.accounts)
        .filter(|meta| meta.is_signer)
        .map(|meta| &meta.pubkey)
}

/// Size of `instructions` paid by `fee_payer` as a V1 transaction, with every
/// limit set and every signature in it: the version byte, the message, then
/// 64 bytes a signature. An error for one over a V1 transaction's other
/// limits: its signers, instructions and addresses.
fn v1_size(fee_payer: &Address, instructions: &[Instruction]) -> Result<usize, SignError> {
    let limits = TransactionConfig::empty()
        .with_priority_fee(u64::MAX)
        .with_compute_unit_limit(u32::MAX)
        .with_loaded_accounts_data_size_limit(u32::MAX)
        .with_heap_size(MAX_HEAP_SIZE);
    let message =
        Message::try_compile_with_config(fee_payer, instructions, Hash::default(), limits)?;
    // A V1 transaction's other limits, which the runtime checks as it reads
    // one.
    for (what, count, most) in [
        (
            "signatures",
            usize::from(message.header.num_required_signatures),
            MAX_SIGNATURES,
        ),
        ("instructions", message.instructions.len(), MAX_INSTRUCTIONS),
        ("addresses", message.account_keys.len(), MAX_ADDRESSES),
    ] {
        if count > usize::from(most) {
            return Err(format!(
                "the transaction has {count} {what}, over the {most} of a V1 transaction"
            )
            .into());
        }
    }
    message.validate()?;
    Ok(1 + message.size() + SIGNATURE_SIZE * usize::from(message.header.num_required_signatures))
}
