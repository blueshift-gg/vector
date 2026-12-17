//! The Vector program for its clients, and for the program itself: its
//! address, its accounts, its errors, and for clients a [`Key`], a public key
//! of one verifier, its [`Account`], and [`execute`], which acts as it.
//!
//! Vector checks no signature: an account names its verifier, the program
//! that does. An account is named by its verifier and its identity, the key
//! it was created with: the PDA seeds are `["vector", sha256(verifier ||
//! identity)]`.
//!
//! This crate knows no verifier. Everything here takes a verifier's address,
//! and treats them all alike: yours, or one with an SDK of its own.
//!
//! The program builds with no default features: only what it shares with its
//! clients. The `client` feature, on by default, adds signers and
//! transactions.
#![cfg_attr(not(feature = "client"), no_std)]

mod error;
mod state;

pub use error::VectorError;
pub use state::{NonceAccount, VectorAccount, VECTOR_SEED};

#[cfg(feature = "idl")]
codama::codama_program!(
    name = "vector",
    address = "vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV"
);
pub use vector_interface::ID;

/// The program's instructions: the first byte of an instruction's data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "idl", derive(codama::CodamaInstructions))]
#[repr(u8)]
pub enum VectorInstruction {
    /// Move the nonce of every signer to the digest their keys signed. The
    /// `Verify` of each comes right before it, in the same order. The
    /// accounts are each signer's vector account, writable, followed by its
    /// nonce account if it signs over one, and then the instructions sysvar.
    #[cfg_attr(
        feature = "idl",
        codama(argument(
            "valid_until",
            number(u64),
            docs = "The last slot the transaction may land in; u64::MAX for none"
        )),
        codama(remaining_accounts(
            argument("signers"),
            writable,
            docs = "Each signer's vector account, then its nonce account if any; last, the instructions sysvar, read-only"
        ))
    )]
    Advance,

    /// Run instructions as the accounts of the transaction's first `Advance`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "instructions_sysvar", default_value = sysvar("instructions"))),
        codama(argument("signers", array(boolean, prefixed_count(number(u8))), docs = "How each signer signs: 0 as its vector account, 1 as its system PDA")),
        codama(argument("instructions", array(struct(field("account_count", number(u8)), field("signers", array(number(u8), prefixed_count(number(u8)))), field("data", size_prefix(bytes, number(u16)))), prefixed_count(number(u8))), docs = "Each instruction: its account count, the index of each account that signs (increasing), and its data")),
        codama(remaining_accounts(argument("accounts"), docs = "Each signer's vector account; then for each instruction, its program and its accounts")),
    )]
    Passthrough,

    /// Create the account of a verifier and a key. For a verifier that adds
    /// to the key, call it again without the key until the nonce is not zero.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer, writable, default_value = payer)),
        codama(account(name = "vector", writable)),
        codama(account(name = "system_program", default_value = program("system"))),
        codama(account(name = "verifier", docs = "The program that checks the key's signatures")),
        codama(argument("mutable_len", number(u16), docs = "The most bytes of the key, from its start, that an update writes; the verifier's own")),
        codama(argument("key", bytes, docs = "What the account is created with; empty to continue an account")),
    )]
    Initialize,

    /// Send lamports from a vector account, above its rent. Runs in a
    /// `Passthrough`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "vector", signer, writable)),
        codama(account(name = "receiver", writable)),
        codama(argument("lamports", number(u64)))
    )]
    Withdraw,

    /// Close a vector account. Runs in a `Passthrough`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "vector", signer, writable)),
        codama(account(name = "receiver", writable))
    )]
    Close,

    /// Make an account of 72 bytes that the program owns a nonce account.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "nonce_account", signer, writable)),
        codama(account(name = "vector"))
    )]
    InitializeNonce,

    /// Close a nonce account. Runs in a `Passthrough`.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "vector", signer)),
        codama(account(name = "nonce_account", writable)),
        codama(account(name = "receiver", writable))
    )]
    CloseNonce,

    /// `Initialize` for an account that exists: give it another verifier and
    /// key, and keep its address. Runs in a `Passthrough`. For a verifier that
    /// adds to the key, `Initialize` continues it, without the key.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "payer", signer, writable, default_value = payer)),
        codama(account(name = "vector", signer, writable)),
        codama(account(name = "system_program", default_value = program("system"))),
        codama(account(
            name = "verifier",
            docs = "The program that checks the new key's signatures"
        )),
        codama(argument("mutable_len", number(u16))),
        codama(argument("key", bytes))
    )]
    Migrate,
}

/// Most signers one `Passthrough` takes: as many as the runtime takes for
/// one call (`MAX_SIGNERS` in Agave's `cpi.rs`).
pub const MAX_PASSTHROUGH_SIGNERS: usize = 16;

#[cfg(feature = "client")]
mod address;
#[cfg(feature = "client")]
mod execute;
#[cfg(feature = "client")]
mod instructions;
#[cfg(feature = "client")]
mod signer;

/// What a key signs: `"vector:" || digest`.
#[cfg(feature = "client")]
pub use vector_interface::signed;
#[cfg(feature = "client")]
pub use {address::*, execute::*, instructions::*, signer::*};
