//! Ed25519, through its verifier program: the identity is the 32-byte
//! public key, and a signature is over `"vector:" || digest`.

use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{
    advance_vector_digest, create_advance_instructions, create_initialize_instruction, signed,
    Scheme,
};
use vector_ed25519::{verify, IDENTITY_LEN};

/// The Ed25519 verifier program.
pub use vector_ed25519::ID as ED25519_VERIFIER;

/// Ed25519. The identity is the 32-byte public key.
pub const ED25519: Scheme = Scheme {
    verifier: ED25519_VERIFIER,
    verify,
};

/// 32-byte Ed25519 public key (the identity) for a signing key.
pub fn ed25519_pubkey(signing_key: &SigningKey) -> [u8; IDENTITY_LEN] {
    signing_key.verifying_key().to_bytes()
}

/// Initialize an Ed25519 vector account. `pubkey` is the 32-byte public key.
pub fn create_initialize_ed25519(payer: &Address, pubkey: &[u8; IDENTITY_LEN]) -> Instruction {
    create_initialize_instruction(payer, &ED25519, pubkey)
}

/// Sign an advance with an Ed25519 key: its `Verify`, then the advance, to put
/// together after `pre_instructions`. Put any passthrough among
/// `pre_instructions` or `post_instructions`, so the signature covers it.
/// Pass `fee_payer` when it is also an account of one of those instructions.
/// `valid_until` is the last slot it may land in; `None` for no expiry.
pub fn sign_advance_instructions_ed25519(
    signing_key: &SigningKey,
    nonce: &[u8; 32],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let identity = ed25519_pubkey(signing_key);
    let (message, digest) = advance_vector_digest(
        &ED25519,
        nonce,
        &identity,
        pre_instructions,
        post_instructions,
        fee_payer,
        valid_until,
    );
    let signature = signing_key.sign(&signed(&digest)).to_bytes();
    create_advance_instructions(&ED25519, &identity, &message, &signature, valid_until)
}

/// Sign an advance with nothing around it. Landing it only moves the nonce,
/// which cancels everything signed against the old one. Its transaction is
/// these instructions and nothing else.
pub fn sign_revocation_instructions_ed25519(
    signing_key: &SigningKey,
    nonce: &[u8; 32],
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    sign_advance_instructions_ed25519(signing_key, nonce, &[], &[], None, valid_until)
}
