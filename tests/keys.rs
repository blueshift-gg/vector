//! The verifiers the tests run, by scheme, and what a client of each does:
//! make an identity of a key, and sign.

use ed25519_dalek::{Signer, SigningKey};
use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use solana_address::Address;
use solana_falcon512::Falcon512Pubkey;
pub use solana_falcon512::{
    FALCON_512_PREPARED_PUBKEY_LEN as FALCON512_IDENTITY_LEN,
    FALCON_512_PUBKEY_LEN as FALCON512_PUBLIC_KEY_LEN,
    FALCON_512_SIGNATURE_LEN as FALCON512_SIGNATURE_LEN,
};
use solana_instruction::Instruction;
pub use solana_xmss::PUBLIC_KEY_LEN as XMSS_PUBLIC_KEY_LEN;
use vector_signer::{signed, signed_hash, Account, Approval, SignError};
use vector_testing::AnyKey;

type Sign<'a> = dyn FnMut(&[u8; 32]) -> Result<Vec<u8>, SignError> + 'a;

/// A key of any verifier, its account, and what signs for it: the digest
/// itself, as the test's `sign` makes a signature of it.
pub struct VectorSigner<'a> {
    account: Account<AnyKey>,
    update: Vec<u8>,
    sign: Box<Sign<'a>>,
}

impl<'a> VectorSigner<'a> {
    pub fn new(
        verifier: Address,
        identity: &[u8],
        signature_len: usize,
        sign: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, SignError> + 'a,
    ) -> Self {
        let key = AnyKey {
            verifier,
            identity: identity.to_vec(),
            identity_len: identity.len(),
            signature_len,
            mutable_len: 0,
        };
        Self {
            account: Account::new(key),
            update: vec![],
            sign: Box::new(sign),
        }
    }

    fn with_key(self, change: impl FnOnce(&mut AnyKey)) -> Self {
        let mut key = self.account.key().clone();
        change(&mut key);
        Self {
            account: Account::from_address(self.account.address(), key),
            ..self
        }
    }

    pub fn with_identity_len(self, identity_len: usize) -> Self {
        self.with_key(|key| key.identity_len = identity_len)
    }

    pub fn with_mutable_len(self, mutable_len: u16) -> Self {
        self.with_key(|key| key.mutable_len = mutable_len)
    }

    pub fn with_update(self, update: Vec<u8>) -> Self {
        Self { update, ..self }
    }

    /// The account at `vector`, which migrated to this key.
    pub fn with_address(self, vector: Address) -> Self {
        let key = self.account.key().clone();
        Self {
            account: Account::from_address(vector, key),
            ..self
        }
    }

    pub fn address(&self) -> Address {
        self.account.address()
    }

    pub fn account(&self) -> &Account<AnyKey> {
        &self.account
    }

    pub fn system_address(&self) -> Address {
        self.account.system_address()
    }

    pub fn initialize(&self, payer: &Address) -> Vec<Instruction> {
        self.account.initialize(payer)
    }

    /// The account at this signer's address moving to this signer's key.
    pub fn migrate(&self, payer: &Address) -> Vec<Instruction> {
        self.account.migrate(payer, self.account.key())
    }

    pub fn sign(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        (self.sign)(digest)
    }

    pub fn at(&mut self, nonce: [u8; 32]) -> Approval<'_> {
        let sign = &mut self.sign;
        (self.account.at(nonce, self.update.clone()))
            .sign_with(move |digest| sign(digest.try_into()?))
    }
}

// The address each verifier in `verifiers/` is built for.
pub const ED25519: Address = Address::from_str_const("ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG");
pub const MLDSA44: Address = Address::from_str_const("MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA");
pub const FALCON512: Address =
    Address::from_str_const("Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb");
pub const SECP256K1: Address =
    Address::from_str_const("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");
pub const EIP191: Address = Address::from_str_const("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");
pub const WINTERNITZ: Address =
    Address::from_str_const("9hvXnkBzR3WgFzx5BhVR4NDhKwHRtFR2EK1UjcdJorv");
pub const XMSS: Address = Address::from_str_const("xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt");

/// What an ML-DSA-44 account is created with, and what it holds once its
/// verifier has added the key prepared.
/// The length of a signature of `verifier`'s scheme: what a signer of it
/// says, for the digest to cover.
pub fn signature_len(verifier: &Address) -> usize {
    match *verifier {
        ED25519 => ed25519_dalek::SIGNATURE_LENGTH,
        // r || s; EIP-191 adds the recovery id.
        SECP256K1 => 64,
        EIP191 => 65,
        FALCON512 => FALCON512_SIGNATURE_LEN,
        MLDSA44 => fips204::ml_dsa_44::SIG_LEN,
        // The key, which the identity commits to, then the signature.
        WINTERNITZ => solana_winternitz::PUBLIC_KEY_LEN + solana_winternitz::SIGNATURE_LEN,
        XMSS => solana_xmss::SIGNATURE_LEN,
        _ => unreachable!("no verifier at {verifier}"),
    }
}

/// How many bytes of the identity an update of `verifier`'s scheme writes:
/// the hash of the next key, or the next leaf.
pub fn mutable_len(verifier: &Address) -> u16 {
    match *verifier {
        WINTERNITZ => 32,
        XMSS => 4,
        _ => 0,
    }
}

pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1_312;
pub const MLDSA44_IDENTITY_LEN: usize = MLDSA44_PUBLIC_KEY_LEN + 20_544;

/// The identity of a Falcon-512 key: the wire key, prepared.
pub fn falcon512_identity(wire: &[u8; FALCON512_PUBLIC_KEY_LEN]) -> [u8; FALCON512_IDENTITY_LEN] {
    *Falcon512Pubkey::<false>::from_bytes(*wire)
        .try_prepare_pubkey()
        .expect("a Falcon-512 key")
        .as_bytes()
}

/// The identity of a Winternitz key: its SHA-256.
pub fn winternitz_identity(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

/// The identity of an XMSS key whose lowest leaf that may sign is `leaf`:
/// the leaf (u32 LE), which an update moves, then the key.
pub fn xmss_identity(key: &[u8], leaf: u32) -> Vec<u8> {
    [&leaf.to_le_bytes()[..], key].concat()
}

/// A Winternitz signer of `key`, of its own account, which names
/// `next_key`. `sign` signs once, the SHA-256 of what Vector signs.
pub fn winternitz<'a>(
    key: &[u8],
    next_key: &[u8],
    mut sign: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, SignError> + 'a,
) -> VectorSigner<'a> {
    let key = key.to_vec();
    VectorSigner::new(
        WINTERNITZ,
        &winternitz_identity(&key),
        signature_len(&WINTERNITZ),
        move |digest| Ok([&key[..], &sign(&signed_hash(digest))?].concat()),
    )
    .with_mutable_len(mutable_len(&WINTERNITZ))
    .with_update(winternitz_identity(next_key).to_vec())
}

/// An XMSS signer of `key`. `sign` signs at `leaf`, the SHA-256 of what
/// Vector signs, and the update moves the lowest leaf that may sign past it.
pub fn xmss<'a>(
    key: &[u8],
    leaf: u32,
    mut sign: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(
        XMSS,
        &xmss_identity(key, 0),
        signature_len(&XMSS),
        move |digest| sign(&signed_hash(digest)),
    )
    .with_mutable_len(mutable_len(&XMSS))
    .with_update((leaf + 1).to_le_bytes().to_vec())
}

/// The identity of an Ed25519 key.
pub fn ed25519_pubkey(signing_key: &SigningKey) -> [u8; 32] {
    signing_key.verifying_key().to_bytes()
}

pub fn ed25519(key: &SigningKey) -> VectorSigner<'static> {
    let key = key.clone();
    VectorSigner::new(
        ED25519,
        &ed25519_pubkey(&key),
        signature_len(&ED25519),
        move |digest| Ok(key.sign(&signed(digest)).to_vec()),
    )
}

/// The identity of a plain secp256k1 key: its compressed point.
pub fn secp256k1_compressed_pubkey(signing_key: &Secp256k1SigningKey) -> [u8; 33] {
    let encoded = signing_key.verifying_key().to_encoded_point(true);
    encoded.as_bytes().try_into().expect("a compressed point")
}

/// The identity of an EIP-191 key, its Ethereum address: the end of the
/// Keccak-256 of its point, `x || y`.
pub fn eip191_eth_address(signing_key: &Secp256k1SigningKey) -> [u8; 20] {
    let uncompressed = signing_key.verifying_key().to_encoded_point(false);
    // Without the leading `0x04`.
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    hash[12..].try_into().expect("20 bytes")
}

/// What a wallet's `personal_sign` of `"vector:" || digest` signs.
pub fn eip191_envelope_hash(digest: &[u8; 32]) -> [u8; 32] {
    Keccak256::new()
        .chain_update(b"\x19Ethereum Signed Message:\n39")
        .chain_update(signed(digest))
        .finalize()
        .into()
}
