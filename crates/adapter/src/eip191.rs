//! EIP-191, through its verifier program: secp256k1 ECDSA in an "Ethereum
//! Signed Message" envelope. The identity is the 20-byte Ethereum address.

use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey as Secp256k1SigningKey};
use sha3::{Digest, Keccak256};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_core::{
    advance_vector_digest, create_advance_instructions, create_initialize_instruction, signed,
    Scheme,
};
use vector_eip191::{verify, IDENTITY_LEN};

/// The EIP-191 verifier program.
pub use vector_eip191::ID as EIP191_VERIFIER;

/// EIP-191. The identity is the 20-byte Ethereum address.
pub const EIP191: Scheme = Scheme {
    verifier: EIP191_VERIFIER,
    verify,
};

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
    create_initialize_instruction(payer, &EIP191, eth_address)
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

/// Sign an advance with an EIP-191 secp256k1 key: its `Verify`, then the advance, to put
/// together after `pre_instructions`. Put any passthrough among
/// `pre_instructions` or `post_instructions`, so the signature covers it.
/// Pass `fee_payer` when it is also an account of one of those instructions.
pub fn sign_advance_instructions_secp256k1_eip191(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
) -> Vec<Instruction> {
    let identity = secp256k1_eip191_eth_address(signing_key);
    let digest = advance_vector_digest(
        &EIP191,
        nonce,
        &identity,
        pre_instructions,
        post_instructions,
        fee_payer,
    );
    let (rs, recid) = signing_key
        .sign_prehash(&eip191_envelope_hash(&digest))
        .expect("secp256k1 signing failed");
    let mut signature = [0u8; 65];
    signature[..64].copy_from_slice(&rs.to_bytes());
    signature[64] = recid.to_byte();
    create_advance_instructions(&EIP191, &identity, &digest, &signature)
}

/// Sign an advance with nothing around it. Landing it only moves the nonce,
/// which cancels everything signed against the old one. Its transaction is
/// these instructions and nothing else.
pub fn sign_revocation_instructions_secp256k1_eip191(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
) -> Vec<Instruction> {
    sign_advance_instructions_secp256k1_eip191(signing_key, nonce, &[], &[], None)
}
