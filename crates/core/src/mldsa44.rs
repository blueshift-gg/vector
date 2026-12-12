//! ML-DSA-44 with an empty FIPS 204 context, through its verifier program.
//! Sign with an external signer: sign [`signed`](crate::signed) of the
//! message.
//!
//! The account is the public key's. It also stores the key expanded, which
//! the verifier adds as the account is created
//! ([`create_initialize_mldsa44`]): [`MLDSA44_IDENTITY_LEN`] bytes in all.

use crate::{create_initialize_instruction, VectorAccount, MAX_PERMITTED_DATA_INCREASE};
use solana_address::Address;
use solana_instruction::Instruction;
use vector_verifier::EXPAND_LEN;

/// The lengths of a public key and of the identity: the public key and its
/// expansion.
pub use vector_mldsa44::{
    IDENTITY_LEN as MLDSA44_IDENTITY_LEN, PUBLIC_KEY_LEN as MLDSA44_PUBLIC_KEY_LEN,
};

/// ML-DSA-44. The identity is the public key.
pub const MLDSA44: Address = vector_mldsa44::ID;

/// Initialize an ML-DSA-44 vector account: `initialize` with the public key,
/// then again without, as many times as the account takes to hold the key
/// expanded. For one transaction, of about 1.2M compute units; anyone can
/// send the later ones, in any transaction.
pub fn create_initialize_mldsa44(
    payer: &Address,
    public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN],
) -> Vec<Instruction> {
    let first = create_initialize_instruction(payer, &MLDSA44, public_key);
    let mut later = first.clone();
    later.data.truncate(1);

    // `Initialize` appends what the verifier returns, a whole `EXPAND_LEN`
    // at a time, while the account can still grow by one, and an account
    // grows by `MAX_PERMITTED_DATA_INCREASE` bytes an instruction.
    let whole = VectorAccount::HEADER_LEN + MLDSA44_IDENTITY_LEN;
    let mut len = VectorAccount::HEADER_LEN + MLDSA44_PUBLIC_KEY_LEN;
    let mut limit = MAX_PERMITTED_DATA_INCREASE;
    let mut instructions = vec![first];
    loop {
        while len + EXPAND_LEN <= limit {
            if len == whole {
                return instructions;
            }
            len = whole.min(len + EXPAND_LEN);
        }
        limit = len + MAX_PERMITTED_DATA_INCREASE;
        instructions.push(later.clone());
    }
}
