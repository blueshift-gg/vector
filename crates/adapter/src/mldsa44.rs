//! ML-DSA-44 with an empty FIPS 204 context, through its verifier program.
//! Sign with an external signer: sign [`signed`](vector_core::signed) of the
//! digest.
//!
//! The account stores the public key prepared, [`mldsa44_identity`]: 20,544
//! bytes, which the verifier expands on chain as the account is created
//! ([`create_initialize_mldsa44`]).

use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use vector_core::{create_initialize_from_instructions, Scheme, SYSTEM_PROGRAM_ID};

/// The ML-DSA-44 verifier program, and the lengths of a public key and of
/// the identity.
pub use vector_mldsa44::{
    ID as MLDSA44_VERIFIER, IDENTITY_LEN as MLDSA44_IDENTITY_LEN,
    PUBLIC_KEY_LEN as MLDSA44_PUBLIC_KEY_LEN,
};

/// ML-DSA-44. The identity is [`mldsa44_identity`] of the public key.
pub const MLDSA44: Scheme = Scheme {
    verifier: MLDSA44_VERIFIER,
    verify: vector_mldsa44::verify,
};

/// The identity of the account of an ML-DSA-44 key: the public key
/// prepared.
pub fn mldsa44_identity(public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN]) -> Vec<u8> {
    vector_mldsa44::prepare(public_key).to_vec()
}

/// Initialize an ML-DSA-44 vector account, in one transaction that `payer`
/// and `scratch` sign: the verifier prepares the key into `scratch`, a new
/// account, `Initialize` copies it from there, and the verifier closes
/// `scratch`, back to `payer`. `lamports` is the rent for
/// [`MLDSA44_IDENTITY_LEN`] bytes, which `payer` holds again afterwards.
pub fn create_initialize_mldsa44(
    payer: &Address,
    scratch: &Address,
    lamports: u64,
    public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
) -> Vec<Instruction> {
    // System `CreateAccount`: its index, lamports, space and owner.
    let create = [
        &0u32.to_le_bytes()[..],
        &lamports.to_le_bytes(),
        &(MLDSA44_IDENTITY_LEN as u64).to_le_bytes(),
        MLDSA44_VERIFIER.as_ref(),
    ]
    .concat();
    let scratch_signs = AccountMeta::new(*scratch, true);
    let mut instructions = vec![
        Instruction {
            program_id: SYSTEM_PROGRAM_ID,
            accounts: vec![AccountMeta::new(*payer, true), scratch_signs.clone()],
            data: create,
        },
        Instruction {
            program_id: MLDSA44_VERIFIER,
            accounts: vec![scratch_signs.clone()],
            data: public_key.to_vec(),
        },
    ];
    instructions.extend(create_initialize_from_instructions(
        payer,
        &MLDSA44,
        &mldsa44_identity(public_key),
        scratch,
    ));
    instructions.push(Instruction {
        program_id: MLDSA44_VERIFIER,
        accounts: vec![scratch_signs, AccountMeta::new(*payer, false)],
        data: Vec::new(),
    });
    instructions
}
