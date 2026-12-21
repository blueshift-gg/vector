//! Tags: how a wallet finds, from its secret alone, every vector account it
//! gave a key.
//!
//! The transaction that gives an account the wallet's key number `index`, the
//! first `Initialize` of a new account or a `Migrate`, carries
//! [`create_tag_instruction`] for [`tag`]`(secret, index)`. Every RPC indexes
//! the addresses a transaction names, and nobody but the wallet names its
//! tags, so [`fetch_tagged`] reads back exactly the wallet's accounts and the
//! key each was given. A migration keeps the address, so an account is found
//! under every key it ever had. Without the secret, a tag is an address like
//! any other.

use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

/// The System program, whose transfer of nothing carries a tag.
const SYSTEM_PROGRAM: Address = Address::from_str_const("11111111111111111111111111111111");

/// Unused tags in a row after which [`fetch_tagged`] stops: as many as a
/// wallet may skip.
pub const TAG_GAP: u32 = 20;

/// The tag of the wallet's key number `index`: an address no account is at.
pub fn tag(secret: &[u8; 32], index: u32) -> Address {
    Address::new_from_array(
        Sha256::new()
            .chain_update(b"vector:tag")
            .chain_update(secret)
            .chain_update(index.to_le_bytes())
            .finalize()
            .into(),
    )
}

/// An instruction that moves nothing and names `tag`, then `vector`: a
/// transfer of 0 lamports from `payer` to itself. 150 compute units, in any
/// transaction.
pub fn create_tag_instruction(payer: &Address, tag: &Address, vector: &Address) -> Instruction {
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*payer, false),
            AccountMeta::new_readonly(*tag, false),
            AccountMeta::new_readonly(*vector, false),
        ],
        // `Transfer`, of 0 lamports.
        data: [&2u32.to_le_bytes()[..], &0u64.to_le_bytes()].concat(),
    }
}

/// Every account the wallet of `secret` gave a key, with that key's index, in
/// the order of the keys: an account that migrated is there once per key. One
/// that closed is too: [`fetch_vector_account`](crate::fetch_vector_account)
/// tells which still are.
#[cfg(feature = "rpc")]
pub async fn fetch_tagged(
    rpc: &solana_rpc_client::nonblocking::rpc_client::RpcClient,
    secret: &[u8; 32],
) -> Result<Vec<(u32, Address)>, crate::SignError> {
    use solana_rpc_client::api::config::RpcTransactionConfig;
    use solana_transaction_status_client_types::{
        option_serializer::OptionSerializer, EncodedTransaction, UiMessage, UiTransactionEncoding,
    };

    let config = RpcTransactionConfig {
        encoding: Some(UiTransactionEncoding::Json),
        commitment: Some(rpc.commitment()),
        max_supported_transaction_version: Some(1),
    };
    let mut found = Vec::new();
    let (mut index, mut unused) = (0, 0);
    while unused < TAG_GAP {
        let tag = tag(secret, index);
        let signatures = rpc.get_signatures_for_address(&tag).await?;
        unused = if signatures.is_empty() { unused + 1 } else { 0 };
        let mut vectors = Vec::new();
        for status in signatures
            .iter()
            .rev()
            .filter(|status| status.err.is_none())
        {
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
            let named = |i: &u8| keys[*i as usize].parse::<Address>();
            for ix in &message.instructions {
                // The tag instruction names the payer twice, then the tag,
                // then the account.
                if ix.accounts.len() != 4 || named(&ix.program_id_index)? != SYSTEM_PROGRAM {
                    continue;
                }
                let vector = named(&ix.accounts[3])?;
                if named(&ix.accounts[2])? == tag && !vectors.contains(&vector) {
                    vectors.push(vector);
                }
            }
        }
        found.extend(vectors.into_iter().map(|vector| (index, vector)));
        index += 1;
    }
    Ok(found)
}
