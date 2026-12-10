//! secp256k1 + EIP-191. The identity is the 20-byte Ethereum address, and
//! what is signed is the digest in a personal-sign envelope.

use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey as Secp256k1SigningKey};
use pinocchio::ProgramResult;
use sha3::{Digest as Sha3Digest, Keccak256};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{
    adapter_identity, adapter_scheme, adapter_signature, advance_vector_digest,
    create_advance_instruction, create_initialize_instruction, signed, verified_advance, Scheme,
};
use vector_eip191::{verify, IDENTITY_LEN, LENGTHS};

/// The EIP-191 verifier program.
pub use vector_eip191::ID as EIP191_VERIFIER;

/// secp256k1 ECDSA in an EIP-191 envelope. The identity is
/// [`eip191_identity`] of the 20-byte Ethereum address.
pub const EIP191: Scheme = adapter_scheme(IDENTITY_LEN, LENGTHS, advance);

fn advance(
    stored: &mut [u8],
    nonce: &mut [u8; 32],
    message: &[u8; 32],
    address: &[u8; 32],
    data: &mut &[u8],
) -> ProgramResult {
    verified_advance(LENGTHS, verify, stored, nonce, message, address, data)
}

/// The identity of the account of an Ethereum address.
pub fn eip191_identity(eth_address: &[u8; IDENTITY_LEN]) -> Vec<u8> {
    adapter_identity(&EIP191_VERIFIER, LENGTHS, eth_address)
}

/// Derive the 20-byte Ethereum address from an uncompressed secp256k1 public
/// key. Accepts the 65-byte `0x04 || x || y` form or the raw 64-byte point.
pub fn eth_address_from_pubkey(uncompressed: &[u8]) -> [u8; IDENTITY_LEN] {
    let point = match uncompressed.len() {
        65 => &uncompressed[1..],
        64 => uncompressed,
        _ => panic!("invalid uncompressed public key length"),
    };
    let hash: [u8; 32] = Keccak256::digest(point).into();
    let mut addr = [0u8; IDENTITY_LEN];
    addr.copy_from_slice(&hash[12..32]);
    addr
}

/// 20-byte Ethereum address of an EIP-191 secp256k1 key.
pub fn secp256k1_eip191_eth_address(signing_key: &Secp256k1SigningKey) -> [u8; IDENTITY_LEN] {
    let verifying_key = signing_key.verifying_key();
    let uncompressed = verifying_key.to_encoded_point(false);
    eth_address_from_pubkey(uncompressed.as_bytes())
}

/// Initialize an EIP-191 vector account. `eth_address` is the 20-byte ETH
/// address (no padding).
pub fn create_initialize_secp256k1_eip191(
    payer: &Address,
    eth_address: &[u8; IDENTITY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &EIP191, &eip191_identity(eth_address))
}

/// `keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || digest)`: what
/// an EIP-191 signer actually signs, for a wallet's `personal_sign` of the 39
/// bytes `"vector:" || digest`. Public for signers that take a prehash.
pub fn eip191_envelope_hash(digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19Ethereum Signed Message:\n39");
    hasher.update(signed(digest));
    hasher.finalize().into()
}

/// Sign an advance with an EIP-191 secp256k1 key. Its `Verify`
/// ([`vector_core::create_verify_instructions`]) goes between
/// `pre_instructions` and it. Put any passthrough among `pre_instructions`
/// or `post_instructions`, so the signature covers it.
/// Pass `fee_payer` when it is also an account of one of those instructions.
pub fn sign_advance_instruction_secp256k1_eip191(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
) -> Instruction {
    let identity = eip191_identity(&secp256k1_eip191_eth_address(signing_key));
    let digest = advance_vector_digest(
        &EIP191,
        nonce,
        &identity,
        pre_instructions,
        post_instructions,
        fee_payer,
    );
    let eth_digest = eip191_envelope_hash(&digest);
    let (sig, recid) = signing_key
        .sign_prehash(&eth_digest)
        .expect("secp256k1 signing failed");
    let mut sig_bytes = [0u8; 65];
    sig_bytes[..64].copy_from_slice(&sig.to_bytes());
    sig_bytes[64] = recid.to_byte();
    create_advance_instruction(&EIP191, &identity, &adapter_signature(&digest, &sig_bytes))
}

/// Sign an advance with nothing around it. Landing it only moves the nonce,
/// which cancels everything signed against the old one. Its transaction is
/// its `Verify` and it, and nothing else.
pub fn sign_revocation_instruction_secp256k1_eip191(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
) -> Instruction {
    sign_advance_instruction_secp256k1_eip191(signing_key, nonce, &[], &[], None)
}
