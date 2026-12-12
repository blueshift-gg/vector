//! The Ed25519 verifier for Vector accounts: its address and its lengths.
//!
//! The identity is the 32-byte public key. A signature is the 64-byte
//! `(R, s)`, over `"vector:" || message`.
#![no_std]

use solana_address::declare_id;

// A placeholder until the program has its deployment key.
declare_id!("7x4nUXXKCHCfg6zCM2eHXcBYFVs7kJWkWqVX5EAR3sNf");

/// Length of the identity: the public key.
pub const IDENTITY_LEN: usize = 32;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 64;
