//! Off-chain helpers for the schemes the Vector program does not verify
//! itself: one module per verifier program, with its `Scheme` constant, its
//! identity and an `initialize` builder. `vector-core` builds everything
//! else, for these accounts as for any other.

pub mod falcon512;

pub use falcon512::*;
