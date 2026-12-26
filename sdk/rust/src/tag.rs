//! Tags: every vector account of a wallet, from the wallet's address alone.
//!
//! A transaction carries [`create_tag_instruction`], signed by the wallet, to
//! list an account under it: when it creates the account, or later, for an
//! account it takes over. A migration keeps the address, so an account stays
//! listed whatever key it holds. Every RPC indexes the addresses a transaction
//! names, so [`fetch_tagged`] is one query for the wallet's tag. Only the
//! wallet's signature lists an account under it: anyone can name its tag, and
//! whatever else names it is ignored.

use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

/// The System program, whose transfer of nothing carries a tag.
const SYSTEM_PROGRAM: Address = Address::from_str_const("11111111111111111111111111111111");

/// The tag of `owner`: an address no account is at, that its tag instructions
/// name.
pub fn tag(owner: &Address) -> Address {
    Address::new_from_array(
        Sha256::new()
            .chain_update(b"vector:tag")
            .chain_update(owner)
            .finalize()
            .into(),
    )
}

/// List `vector` under `owner`, who signs: a transfer of 0 lamports from
/// `owner` to itself, naming its tag, then `vector`. 150 compute units, in any
/// transaction.
pub fn create_tag_instruction(owner: &Address, vector: &Address) -> Instruction {
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![
            AccountMeta::new(*owner, true),
            AccountMeta::new(*owner, false),
            AccountMeta::new_readonly(tag(owner), false),
            AccountMeta::new_readonly(*vector, false),
        ],
        // `Transfer`, of 0 lamports.
        data: [&2u32.to_le_bytes()[..], &0u64.to_le_bytes()].concat(),
    }
}

/// Every account listed under `owner`, oldest first. One that migrated is
/// there, at the address it keeps; one that closed is too:
/// [`fetch_vector_account`](crate::fetch_vector_account) reads what each holds
/// now.
#[cfg(feature = "rpc")]
pub async fn fetch_tagged(
    rpc: &solana_rpc_client::nonblocking::rpc_client::RpcClient,
    owner: &Address,
) -> Result<Vec<Address>, crate::SignError> {
    use solana_rpc_client::{
        api::config::RpcTransactionConfig, rpc_client::GetConfirmedSignaturesForAddress2Config,
    };
    use solana_transaction_status_client_types::{
        option_serializer::OptionSerializer, EncodedTransaction, UiMessage, UiTransactionEncoding,
    };

    let tag = tag(owner);
    let (mut signatures, mut before) = (Vec::new(), None);
    loop {
        let config = GetConfirmedSignaturesForAddress2Config {
            before: before.take(),
            commitment: Some(rpc.commitment()),
            ..Default::default()
        };
        let page = rpc
            .get_signatures_for_address_with_config(&tag, config)
            .await?;
        let Some(last) = page.last() else { break };
        before = Some(last.signature.parse()?);
        signatures.extend(page.into_iter().filter(|status| status.err.is_none()));
    }
    let config = RpcTransactionConfig {
        encoding: Some(UiTransactionEncoding::Json),
        commitment: Some(rpc.commitment()),
        max_supported_transaction_version: Some(1),
    };
    let mut listed = Vec::new();
    // A transaction that landed moved lamports from the owner: the owner
    // signed it.
    for status in signatures.iter().rev() {
        let tx = rpc
            .get_transaction_with_config(&status.signature.parse()?, config)
            .await?
            .transaction;
        let (EncodedTransaction::Json(tx), Some(meta)) = (tx.transaction, tx.meta) else {
            continue;
        };
        let UiMessage::Raw(message) = tx.message else {
            continue;
        };
        let mut keys = message.account_keys;
        if let OptionSerializer::Some(loaded) = meta.loaded_addresses {
            keys.extend(loaded.writable.into_iter().chain(loaded.readonly));
        }
        let key = |i: &u8| keys[*i as usize].parse::<Address>();
        for ix in &message.instructions {
            // A tag instruction: the owner twice, then its tag, then the
            // account.
            if ix.accounts.len() != 4 || key(&ix.program_id_index)? != SYSTEM_PROGRAM {
                continue;
            }
            let named = ix.accounts.iter().map(key).collect::<Result<Vec<_>, _>>()?;
            if named[..3] == [*owner, *owner, tag] && !listed.contains(&named[3]) {
                listed.push(named[3]);
            }
        }
    }
    Ok(listed)
}
