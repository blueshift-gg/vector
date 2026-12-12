//! The Vector program for its clients, and for the program itself: its
//! address, its accounts, its errors, and builders for its instructions and
//! for the message that keys sign.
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
//! clients. The `client` feature, on by default, adds the builders.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;

mod error;
mod state;

pub use error::VectorError;
pub use state::{NonceAccount, VectorAccount, VECTOR_SEED};

declare_id!("vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV");

/// The program's instructions: the first byte of an instruction's data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VectorInstruction {
    Advance,
    Passthrough,
    Initialize,
    Withdraw,
    Close,
    InitializeNonce,
    CloseNonce,
}

/// An `Advance`'s `valid_until` that never expires.
pub const NEVER_EXPIRES: u64 = u64::MAX;

/// Most signers one `Passthrough` takes: as many as the runtime takes for
/// one call (`MAX_SIGNERS` in Agave's `cpi.rs`).
pub const MAX_PASSTHROUGH_SIGNERS: usize = 16;

#[cfg(feature = "client")]
mod address;
#[cfg(feature = "client")]
mod instructions;
#[cfg(feature = "client")]
mod message;

/// What a key signs: `"vector:" || message`.
#[cfg(feature = "client")]
pub use solana_vector_verifier::{signed, SIGNED_LEN, SIGNED_PREFIX};
#[cfg(feature = "client")]
pub use {address::*, instructions::*, message::*};
