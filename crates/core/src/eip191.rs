//! EIP-191, through its verifier program: secp256k1 ECDSA in an "Ethereum
//! Signed Message" envelope. The identity is the 20-byte Ethereum address.

use crate::{
    advance_vector_digest, create_advance_instructions, create_initialize_instruction, signed,
    AdvanceSigner, Scheme,
};
use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey as Secp256k1SigningKey};
use sha3::{Digest, Keccak256};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_eip191::{verify, IDENTITY_LEN};

/// The EIP-191 verifier program.
pub use vector_eip191::ID as EIP191_VERIFIER;

/// EIP-191. The identity is the 20-byte Ethereum address.
pub const EIP191: Scheme = Scheme {
    verifier: EIP191_VERIFIER,
    verify,
};

/// 20-byte Ethereum address of an EIP-191 secp256k1 key: the end of the
/// Keccak-256 of its point, `x || y`.
pub fn secp256k1_eip191_eth_address(signing_key: &Secp256k1SigningKey) -> [u8; IDENTITY_LEN] {
    let uncompressed = signing_key.verifying_key().to_encoded_point(false);
    // Without the leading `0x04`.
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    hash[12..].try_into().expect("20 bytes")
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
/// `valid_until` is the last slot it may land in; `None` for no expiry.
pub fn sign_advance_instructions_secp256k1_eip191(
    signing_key: &Secp256k1SigningKey,
    nonce: &[u8; 32],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let identity = secp256k1_eip191_eth_address(signing_key);
    let signer = AdvanceSigner::new(&EIP191, &identity);
    let (message, digest) = advance_vector_digest(
        valid_until,
        &signer,
        nonce,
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
    create_advance_instructions(valid_until, &message, &[(signer, &signature)])
}
