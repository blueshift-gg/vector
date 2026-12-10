//! Off-chain helpers for constructing Vector program instructions and
//! computing the digests the on-chain program checks.
//!
//! One on-chain program, [`PROGRAM_ID`], serves every signing scheme, and
//! checks no signature: an account names the verifier program of its scheme.
//! An account is named by its verifier and its identity, the key it was
//! created with: the PDA seeds are `["vector", sha256(verifier ||
//! identity)]`. A [`Scheme`] is a verifier and its check; the `vector-adapter`
//! crate has one for each verifier.
//!
//! This crate depends on the program crate, so the program ID, the account
//! header and the discriminators are the program's own.
//!
//! # Layout
//!
//! - [`scheme`] — the [`Scheme`] descriptor, the [`VectorAccount`] header,
//!   and canonical PDA derivation ([`find_vector_pda`]).
//! - [`instructions`] — generic builders ([`create_initialize_instruction`],
//!   [`create_initialize_from_instructions`], [`create_advance_instructions`],
//!   [`create_passthrough_instruction`], close/withdraw sub-instructions).
//! - [`digest`] — [`advance_vector_digest`], the value clients sign.
//! - [`verify`] — [`verify_advance_signature`], the offline check of an
//!   `advance` signature. It returns the digest, the account's next nonce.
//!
//! Everything is re-exported flat at the crate root.

pub mod digest;
pub mod instructions;
pub mod scheme;
pub mod verify;

pub use digest::*;
pub use instructions::*;
pub use scheme::*;
pub use verify::*;
