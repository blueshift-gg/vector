//! ML-DSA-44 with an empty FIPS 204 context, through its verifier program.
//! Sign with an external signer: sign [`signed`](vector_core::signed) of the
//! digest.
//!
//! The account stores the hash of the public key. The key itself is
//! prepared once into a key account of the verifier
//! ([`create_prepare_mldsa44`]), which every advance then names: set it as
//! the signer's [`verify_accounts`](vector_core::AdvanceSigner::verify_accounts).

use pinocchio::{error::ProgramError, ProgramResult};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_ml_dsa::ml_dsa_44::VerifyingKey;
use vector_core::{create_initialize_instruction, Entry, Scheme, SYSTEM_PROGRAM_ID};
use vector_mldsa44::{check, IDENTITY_LEN};

/// The ML-DSA-44 verifier program, and the lengths of a public key and of
/// the key account that holds it prepared.
pub use vector_mldsa44::{
    ID as MLDSA44_VERIFIER, PREPARED_LEN as MLDSA44_PREPARED_LEN,
    PUBLIC_KEY_LEN as MLDSA44_PUBLIC_KEY_LEN,
};

/// ML-DSA-44. The identity is [`mldsa44_identity`] of the public key.
/// Offline, its check takes the public key itself.
pub const MLDSA44: Scheme = Scheme {
    verifier: MLDSA44_VERIFIER,
    verify,
};

/// As on chain, with the key prepared here in place of a key account.
fn verify(public_key: &[u8], entry: &Entry) -> ProgramResult {
    let public_key = VerifyingKey::<false>::from_slice(public_key)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let key = public_key.prepare();
    check(&key, key.public_key_hash(), entry)
}

/// The identity of the account of an ML-DSA-44 key: the public key's hash
/// (`tr` in FIPS 204).
pub fn mldsa44_identity(public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN]) -> [u8; IDENTITY_LEN] {
    VerifyingKey::<false>::from_bytes(public_key).public_key_hash()
}

/// Initialize an ML-DSA-44 vector account.
pub fn create_initialize_mldsa44(
    payer: &Address,
    public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
) -> Instruction {
    create_initialize_instruction(payer, &MLDSA44, &mldsa44_identity(public_key))
}

/// Prepare an ML-DSA-44 key into `key_account`, a new account: a System
/// `CreateAccount` and the verifier's `Prepare`, for one transaction that
/// `payer` and `key_account` sign. `lamports` is the rent for
/// [`MLDSA44_PREPARED_LEN`] bytes. Prepare a key once: every account and
/// every advance of that key can name the one key account.
pub fn create_prepare_mldsa44(
    payer: &Address,
    key_account: &Address,
    lamports: u64,
    public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
) -> [Instruction; 2] {
    // System `CreateAccount`: its index, lamports, space and owner.
    let mut create = 0u32.to_le_bytes().to_vec();
    create.extend_from_slice(&lamports.to_le_bytes());
    create.extend_from_slice(&(MLDSA44_PREPARED_LEN as u64).to_le_bytes());
    create.extend_from_slice(MLDSA44_VERIFIER.as_ref());
    [
        Instruction {
            program_id: SYSTEM_PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(*key_account, true),
            ],
            data: create,
        },
        Instruction {
            program_id: MLDSA44_VERIFIER,
            accounts: vec![AccountMeta::new(*key_account, true)],
            data: public_key.to_vec(),
        },
    ]
}
