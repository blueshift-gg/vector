//! Off-chain helpers for the Vector program and its verifier programs:
//! build its instructions, and compute the message keys sign.
//!
//! One on-chain program, [`PROGRAM_ID`], serves every signing scheme, and
//! checks no signature: an account names the verifier program of its scheme.
//! An account is named by its verifier and its identity, the key it was
//! created with: the PDA seeds are `["vector", sha256(verifier ||
//! identity)]`. A [`Scheme`] is its verifier program.
//!
//! This crate depends on the program crates, so the program IDs, the
//! account header, the discriminators and the lengths are the programs' own.
//!
//! # Layout
//!
//! - `scheme`: [`Scheme`], the [`VectorAccount`] header, and canonical PDA
//!   derivation ([`find_vector_pda`]).
//! - `instructions`: builders for every scheme
//!   ([`create_initialize_instruction`], [`create_advance_instructions`],
//!   [`create_passthrough_instruction`], close/withdraw sub-instructions).
//! - `message`: [`advance_message`], what every key of an advance signs,
//!   and each account's next nonce.
//! - one module for each verifier, with its [`Scheme`], its identity, its
//!   `initialize` builder, and a signer where this crate has one.
//!
//! Everything is exported at the crate root.

mod instructions;
mod message;
mod scheme;

mod ed25519;
mod eip191;
mod falcon512;
mod mldsa44;
mod secp256k1;
mod winternitz;
mod xmss;

pub use ed25519::*;
pub use eip191::*;
pub use falcon512::*;
pub use instructions::*;
pub use message::*;
pub use mldsa44::*;
pub use scheme::*;
pub use secp256k1::*;
pub use winternitz::*;
pub use xmss::*;
