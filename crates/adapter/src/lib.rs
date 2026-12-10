//! Off-chain helpers for the schemes the Vector program does not verify
//! itself: one module per verifier program, with its `Scheme` constant, its
//! identity, an `initialize` builder, and a signer where this crate has
//! one. `vector-core` builds everything else, for these accounts as for any
//! other.
//!
//! The `Verify` of each of these signers goes right before its advance:
//! [`vector_core::create_verify_instructions`].

pub mod eip191;
pub mod falcon512;
pub mod secp256k1;
pub mod winternitz;
pub mod xmss;

pub use eip191::*;
pub use falcon512::*;
pub use secp256k1::*;
pub use winternitz::*;
pub use xmss::*;
