//! Plain secp256k1 ECDSA, through its verifier program: the identity is the
//! 33-byte sec1-compressed pubkey, verified via standard ECDSA (no envelope,
//! no recovery byte).

use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey as Secp256k1SigningKey};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{
    advance_vector_digest, create_advance_instructions, create_initialize_instruction, signed,
    Scheme,
};
use vector_secp256k1::{verify, IDENTITY_LEN};

/// The plain secp256k1 ECDSA verifier program.
pub use vector_secp256k1::ID as SECP256K1_VERIFIER;

/// Plain secp256k1 ECDSA. The identity is the 33-byte compressed pubkey.
pub const SECP256K1: Scheme = Scheme {
    verifier: SECP256K1_VERIFIER,
    verify,
};

/// 33-byte sec1-compressed secp256k1 public key (the identity).
pub fn secp256k1_compressed_pubkey(signing_key: &Secp256k1SigningKey) -> [u8; IDENTITY_LEN] {
    let encoded = signing_key.verifying_key().to_encoded_point(true);
    encoded.as_bytes().try_into().expect("a compressed point")
}

/// Initialize a plain-secp256k1 (compressed-pubkey) ECDSA vector account.
pub fn create_initialize_secp256k1_ecdsa(
    payer: &Address,
    compressed_pubkey: &[u8; IDENTITY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &SECP256K1, compressed_pubkey)
}

/// Sign an advance with a plain secp256k1 key: its `Verify`, then the advance, to put
/// together after `pre_instructions`. Put any passthrough among
/// `pre_instructions` or `post_instructions`, so the signature covers it.
/// Pass `fee_payer` when it is also an account of one of those instructions.
pub fn sign_advance_instructions_secp256k1_ecdsa(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
) -> Vec<Instruction> {
    let identity = secp256k1_compressed_pubkey(signing_key);
    let digest = advance_vector_digest(
        &SECP256K1,
        nonce,
        &identity,
        pre_instructions,
        post_instructions,
        fee_payer,
    );
    let (signature, _recid) = signing_key
        .sign_prehash(&Sha256::digest(signed(&digest)))
        .expect("secp256k1 signing failed");
    let signature = signature.to_bytes();
    create_advance_instructions(&SECP256K1, &identity, &digest, &signature)
}

/// Sign an advance with nothing around it. Landing it only moves the nonce,
/// which cancels everything signed against the old one. Its transaction is
/// these instructions and nothing else.
pub fn sign_revocation_instructions_secp256k1_ecdsa(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
) -> Vec<Instruction> {
    sign_advance_instructions_secp256k1_ecdsa(signing_key, nonce, &[], &[], None)
}
