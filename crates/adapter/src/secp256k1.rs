//! Plain secp256k1 ECDSA scheme: identity is the 33-byte sec1-compressed
//! pubkey, verified via standard ECDSA (no envelope, no recovery byte).

use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey as Secp256k1SigningKey};
use pinocchio::ProgramResult;
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{
    adapter_identity, adapter_scheme, adapter_signature, advance_vector_digest,
    create_advance_instruction, create_initialize_instruction, signed, verified_advance, Scheme,
};
use vector_secp256k1::{verify, IDENTITY_LEN, LENGTHS};

/// The plain secp256k1 ECDSA verifier program.
pub use vector_secp256k1::ID as SECP256K1_VERIFIER;

/// Plain secp256k1 ECDSA. The identity is [`secp256k1_identity`] of the
/// 33-byte compressed pubkey.
pub const SECP256K1: Scheme = adapter_scheme(IDENTITY_LEN, LENGTHS, advance);

fn advance(
    stored: &mut [u8],
    nonce: &mut [u8; 32],
    message: &[u8; 32],
    address: &[u8; 32],
    data: &mut &[u8],
) -> ProgramResult {
    verified_advance(LENGTHS, verify, stored, nonce, message, address, data)
}

/// The identity of the account of a compressed secp256k1 public key.
pub fn secp256k1_identity(compressed_pubkey: &[u8; IDENTITY_LEN]) -> Vec<u8> {
    adapter_identity(&SECP256K1_VERIFIER, LENGTHS, compressed_pubkey)
}

/// 33-byte sec1-compressed secp256k1 public key.
pub fn secp256k1_compressed_pubkey(signing_key: &Secp256k1SigningKey) -> [u8; IDENTITY_LEN] {
    let encoded = signing_key.verifying_key().to_encoded_point(true);
    encoded.as_bytes().try_into().expect("a compressed point")
}

/// Initialize a plain-secp256k1 (compressed-pubkey) ECDSA vector account.
pub fn create_initialize_secp256k1_ecdsa(
    payer: &Address,
    compressed_pubkey: &[u8; IDENTITY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &SECP256K1, &secp256k1_identity(compressed_pubkey))
}

/// Sign an advance with a plain secp256k1 key. Its `Verify`
/// ([`vector_core::create_verify_instructions`]) goes between
/// `pre_instructions` and it. Put any passthrough among `pre_instructions`
/// or `post_instructions`, so the signature covers it.
/// Pass `fee_payer` when it is also an account of one of those instructions.
pub fn sign_advance_instruction_secp256k1_ecdsa(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
) -> Instruction {
    let identity = secp256k1_identity(&secp256k1_compressed_pubkey(signing_key));
    let digest = advance_vector_digest(
        &SECP256K1,
        nonce,
        &identity,
        pre_instructions,
        post_instructions,
        fee_payer,
    );
    let (sig, _recid) = signing_key
        .sign_prehash(&Sha256::digest(signed(&digest)))
        .expect("secp256k1 signing failed");
    let signature = adapter_signature(&digest, &sig.to_bytes());
    create_advance_instruction(&SECP256K1, &identity, &signature)
}

/// Sign an advance with nothing around it. Landing it only moves the nonce,
/// which cancels everything signed against the old one. Its transaction is
/// its `Verify` and it, and nothing else.
pub fn sign_revocation_instruction_secp256k1_ecdsa(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
) -> Instruction {
    sign_advance_instruction_secp256k1_ecdsa(signing_key, nonce, &[], &[], None)
}
