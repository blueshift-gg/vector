//! One module per signing scheme: its `Scheme` constant, an `initialize`
//! builder, and a signer where this crate has one.

pub mod ed25519;
pub mod mldsa44;
