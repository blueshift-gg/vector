//! EIP-191, through its verifier program: secp256k1 ECDSA in an "Ethereum
//! Signed Message" envelope. The identity is the 20-byte Ethereum address.

use crate::signed;
use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey as Secp256k1SigningKey};
use sha3::{Digest, Keccak256};
use solana_address::Address;
use vector_eip191::IDENTITY_LEN;

/// EIP-191. The identity is the 20-byte Ethereum address.
pub const EIP191: Address = vector_eip191::ID;

/// 20-byte Ethereum address of an EIP-191 secp256k1 key: the end of the
/// Keccak-256 of its point, `x || y`.
pub fn eip191_eth_address(signing_key: &Secp256k1SigningKey) -> [u8; IDENTITY_LEN] {
    let uncompressed = signing_key.verifying_key().to_encoded_point(false);
    // Without the leading `0x04`.
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    hash[12..].try_into().expect("20 bytes")
}

/// `keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || message)`: what
/// an EIP-191 signer actually signs, for a wallet's `personal_sign` of the 39
/// bytes `"vector:" || message`. Public for signers that take a prehash.
pub fn eip191_envelope_hash(message: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19Ethereum Signed Message:\n39");
    hasher.update(signed(message));
    hasher.finalize().into()
}

/// Sign an advance's message ([`advance_message`](crate::advance_message))
/// as a wallet's `personal_sign` of `"vector:" || message`: `r || s || v`,
/// with `v` the recovery id.
pub fn sign_message_eip191(signing_key: &Secp256k1SigningKey, message: &[u8; 32]) -> [u8; 65] {
    let (rs, recid) = signing_key
        .sign_prehash(&eip191_envelope_hash(message))
        .expect("secp256k1 signing failed");
    let mut signature = [0u8; 65];
    signature[..64].copy_from_slice(&rs.to_bytes());
    signature[64] = recid.to_byte();
    signature
}
