//! Off-chain helpers for the Vector program and its verifier programs:
//! build its instructions, compute the digests keys sign, and check
//! signatures offline.
//!
//! One on-chain program, [`PROGRAM_ID`], serves every signing scheme, and
//! checks no signature: an account names the verifier program of its scheme.
//! An account is named by its verifier and its identity, the key it was
//! created with: the PDA seeds are `["vector", sha256(verifier ||
//! identity)]`. A [`Scheme`] is a verifier and its check.
//!
//! This crate depends on the program crates, so the program IDs, the
//! account header, the discriminators and each verifier's check are the
//! programs' own.
//!
//! # Layout
//!
//! - [`scheme`] — the [`Scheme`] descriptor, the [`VectorAccount`] header,
//!   and canonical PDA derivation ([`find_vector_pda`]).
//! - [`instructions`] — builders for every scheme
//!   ([`create_initialize_instruction`], [`create_advance_instructions`],
//!   [`create_passthrough_instruction`], close/withdraw sub-instructions).
//! - [`digest`] — [`advance_message`] and [`signer_digest`]: what goes in
//!   the instructions, and what a key signs.
//! - [`verify`] — [`verify_advance`], the offline check of an advance's
//!   signatures. It returns each digest, an account's next nonce.
//! - one module for each verifier, with its [`Scheme`], its identity, its
//!   `initialize` builder, and a signer where this crate has one.
//!
//! Everything is re-exported flat at the crate root.

pub mod digest;
pub mod instructions;
pub mod scheme;
pub mod verify;

pub mod ed25519;
pub mod eip191;
pub mod falcon512;
pub mod mldsa44;
pub mod secp256k1;
pub mod winternitz;
pub mod xmss;

pub use digest::*;
pub use ed25519::*;
pub use eip191::*;
pub use falcon512::*;
pub use instructions::*;
pub use mldsa44::*;
pub use scheme::*;
pub use secp256k1::*;
pub use verify::*;
pub use winternitz::*;
pub use xmss::*;
