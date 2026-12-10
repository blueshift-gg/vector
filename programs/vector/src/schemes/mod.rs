//! One file per signing scheme the program verifies, each a
//! [`SigningScheme`] impl on the identity it stores, and the [`adapter`]
//! for every scheme it does not.

use pinocchio::error::ProgramError;

use crate::{
    scheme::{Scheme, SigningScheme},
    state::{NonceAccount, VectorAccount},
};

pub mod adapter;
pub mod ed25519;
pub mod mldsa44;

use self::{ed25519::Ed25519, mldsa44::MlDsa44};

// `Advance` tells a nonce account from a vector account by its length. An
// adapter account is longer than its header, which is longer.
const _: () = {
    let schemes = [Scheme::of::<Ed25519>(), Scheme::of::<MlDsa44>()];
    let mut i = 0;
    while i < schemes.len() {
        assert!(schemes[i].account_len != NonceAccount::LEN);
        i += 1;
    }
    assert!(VectorAccount::HEADER_LEN > NonceAccount::LEN);
};

/// Every scheme the program serves, by the byte in the account header. A
/// byte two schemes claimed would be an unreachable pattern. Zero is not
/// one: an account anyone assigns to the program has zeroed data, and must
/// not read as an account of some scheme.
///
/// `stored` is what the account holds after its header, or the key
/// `Initialize` is given: an adapter's lengths are there.
pub fn scheme(id: u8, stored: &[u8]) -> Result<Scheme, ProgramError> {
    Ok(*match id {
        Ed25519::ID => &const { Scheme::of::<Ed25519>() },
        MlDsa44::ID => &const { Scheme::of::<MlDsa44>() },
        // Its lengths are the account's own.
        adapter::ID => return adapter::scheme(stored),
        _ => return Err(ProgramError::InvalidInstructionData),
    })
}
