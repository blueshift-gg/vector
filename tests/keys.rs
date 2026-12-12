//! The keys the suite signs with: each verifier, by its scheme, and how a
//! client of it makes an identity and a signature.

use ed25519_dalek::{Signer, SigningKey};
use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey as Secp256k1SigningKey};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use solana_vector_sdk::signed;

pub use solana_vector_ed25519_sdk::ID as ED25519;
pub use solana_vector_mldsa44_sdk::{
    ID as MLDSA44, IDENTITY_LEN as MLDSA44_IDENTITY_LEN, PUBLIC_KEY_LEN as MLDSA44_PUBLIC_KEY_LEN,
};
pub use vector_eip191::ID as EIP191;
pub use vector_falcon512::{
    prepare as falcon512_identity, ID as FALCON512, PUBLIC_KEY_LEN as FALCON512_PUBLIC_KEY_LEN,
    SIGNATURE_LEN as FALCON512_SIGNATURE_LEN,
};
pub use vector_secp256k1::ID as SECP256K1;
pub use vector_winternitz::ID as WINTERNITZ;
pub use vector_xmss::{identity as xmss_next_key, ID as XMSS};

/// Length of an XMSS public key.
pub const XMSS_PUBLIC_KEY_LEN: usize = vector_xmss::IDENTITY_LEN - 4;

/// The identity of an XMSS account: its first key, with every leaf unused.
pub fn xmss_identity(public_key: &[u8; XMSS_PUBLIC_KEY_LEN]) -> [u8; vector_xmss::IDENTITY_LEN] {
    xmss_next_key(public_key, 0)
}

/// The identity of an Ed25519 key.
pub fn ed25519_pubkey(signing_key: &SigningKey) -> [u8; 32] {
    signing_key.verifying_key().to_bytes()
}

pub fn sign_message_ed25519(signing_key: &SigningKey, message: &[u8; 32]) -> [u8; 64] {
    signing_key.sign(&signed(message)).to_bytes()
}

/// The identity of a plain secp256k1 key: its compressed point.
pub fn secp256k1_compressed_pubkey(signing_key: &Secp256k1SigningKey) -> [u8; 33] {
    let encoded = signing_key.verifying_key().to_encoded_point(true);
    encoded.as_bytes().try_into().expect("a compressed point")
}

/// `r || s` over the SHA-256 of `"vector:" || message`.
pub fn sign_message_secp256k1(signing_key: &Secp256k1SigningKey, message: &[u8; 32]) -> [u8; 64] {
    let (signature, _recid) = signing_key
        .sign_prehash(&Sha256::digest(signed(message)))
        .expect("secp256k1 signing failed");
    signature.to_bytes().into()
}

/// The identity of an EIP-191 key, its Ethereum address: the end of the
/// Keccak-256 of its point, `x || y`.
pub fn eip191_eth_address(signing_key: &Secp256k1SigningKey) -> [u8; 20] {
    let uncompressed = signing_key.verifying_key().to_encoded_point(false);
    // Without the leading `0x04`.
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    hash[12..].try_into().expect("20 bytes")
}

/// What a wallet's `personal_sign` of `"vector:" || message` signs.
pub fn eip191_envelope_hash(message: &[u8; 32]) -> [u8; 32] {
    Keccak256::new()
        .chain_update(b"\x19Ethereum Signed Message:\n39")
        .chain_update(signed(message))
        .finalize()
        .into()
}

/// `r || s || v`, with `v` the recovery id.
pub fn sign_message_eip191(signing_key: &Secp256k1SigningKey, message: &[u8; 32]) -> [u8; 65] {
    let (rs, recid) = signing_key
        .sign_prehash(&eip191_envelope_hash(message))
        .expect("secp256k1 signing failed");
    let mut signature = [0u8; 65];
    signature[..64].copy_from_slice(&rs.to_bytes());
    signature[64] = recid.to_byte();
    signature
}
