use core::mem::{offset_of, size_of};

use pinocchio::error::ProgramError;
use solana_mayo2::{Mayo2PreparedPubkey, Mayo2Pubkey, Mayo2Signature, MAYO2_PREPARED_PUBKEY_LEN};

use crate::{
    scheme::{write, SigningScheme, SIGNED_LEN},
    state::VectorAccount,
};

/// MAYO-2 (NIST Round 3). The key is the 2,928-byte compact public key; a
/// signature is 239 bytes.
///
/// The account stores the compact key and its prepared form, about 120 KB:
/// the expanded `P1`, `P2`, `P3` that verifying would otherwise derive from
/// the key every time (millions of compute units of AES). It is created
/// short and later `Initialize` calls grow it, each filling in the prepared
/// key as far as the account then reaches. Expanding takes about 7M compute
/// units in all, so the calls span several transactions; until the last one
/// the account is not complete, and `Advance` refuses it.
#[repr(C)]
pub struct Mayo2 {
    public_key: [u8; size_of::<Mayo2Pubkey>()],
    /// Keeps the prepared key at a multiple of 8 in the account.
    _pad: [u8; 4],
    prepared: [u8; MAYO2_PREPARED_PUBKEY_LEN],
}

const PREPARED: usize = offset_of!(Mayo2, prepared);

/// The prepared key is read in place, as 64-bit limbs, so it must sit at a
/// multiple of 8 in the account. Account data is 8-byte aligned.
const _: () = assert!((VectorAccount::HEADER_LEN + PREPARED).is_multiple_of(8));

unsafe impl SigningScheme for Mayo2 {
    const ID: u8 = 8;
    type Key = Mayo2Pubkey;
    type Signature = Mayo2Signature;
    type NextKey = [u8; 0];

    fn initialize(key: &Mayo2Pubkey, identity: &mut [u8]) -> Result<(), ProgramError> {
        // Every byte string is a compact key: there is nothing to validate.
        write(identity, key.as_bytes())?;
        prepare(identity, 0)
    }

    fn grow(identity: &mut [u8], from: usize) -> Result<(), ProgramError> {
        prepare(identity, from)
    }

    fn advance(
        &mut self,
        signed: &[u8; SIGNED_LEN],
        signature: &Mayo2Signature,
        _next_key: &[u8; 0],
    ) -> Result<(), ProgramError> {
        let prepared = Mayo2PreparedPubkey::try_from_slice(&self.prepared)
            .map_err(|_| ProgramError::InvalidAccountData)?;
        if signature.verify_with_prepared(signed, prepared) {
            Ok(())
        } else {
            Err(ProgramError::MissingRequiredSignature)
        }
    }
}

/// Fill in the prepared key from where the identity ended, `from` bytes,
/// to where it ends now.
fn prepare(identity: &mut [u8], from: usize) -> Result<(), ProgramError> {
    let (public_key, rest) = identity
        .split_at_mut_checked(PREPARED)
        .ok_or(ProgramError::AccountDataTooSmall)?;
    let public_key = Mayo2Pubkey::try_from_slice(&public_key[..size_of::<Mayo2Pubkey>()])
        .map_err(|_| ProgramError::InvalidAccountData)?;
    public_key
        .prepare_prefix_into(rest, from.saturating_sub(PREPARED))
        .map_err(|_| ProgramError::InvalidAccountData)
}
