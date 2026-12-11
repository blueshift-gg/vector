//! Check `advance` signatures offline with each verifier program's own
//! check, so it cannot disagree with the chain.

use pinocchio::error::ProgramError;
use solana_address::Address;
use solana_instruction::Instruction;

use crate::instructions::AdvanceSigner;
use crate::message::advance_message;
use crate::scheme::{find_vector_pda, Entry, VectorError};

/// Why an offline check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The identity is not a key its verifier can read.
    InvalidIdentity,
    /// The signature is not one the scheme can read.
    MalformedSignature,
    /// The signature does not verify over the recomputed message.
    SignatureInvalid,
    /// The advance's `valid_until` is before the slot checked against.
    Expired,
    /// The verifier refused the signature with this code of its own (a
    /// Winternitz key reused, an XMSS leaf used), or the program would with
    /// this code of its own (`VectorError::KeyRotates` or `ListedTwice`).
    Rejected(u32),
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VerifyError::InvalidIdentity => f.write_str("the identity is not a key of its scheme"),
            VerifyError::MalformedSignature => {
                f.write_str("the signature is not one its scheme can read")
            }
            VerifyError::SignatureInvalid => f.write_str(
                "the signature does not verify over the recomputed advance message: the signed \
                 payload differs from this instruction layout, nonce, or identity",
            ),
            VerifyError::Expired => f.write_str("the transaction's valid_until slot has passed"),
            VerifyError::Rejected(code) => {
                write!(f, "refused with custom error {code}")
            }
        }
    }
}

impl std::error::Error for VerifyError {}

/// One signer of an advance to check: who it is, the nonce it signed over,
/// and its signature.
#[derive(Clone, Copy, Debug)]
pub struct AdvanceEntry<'a> {
    /// The signer, as it is listed in the advance.
    pub signer: AdvanceSigner<'a>,
    /// The nonce it signed over: its account's own, or over its nonce
    /// account, [`signed_nonce`](crate::signed_nonce).
    pub nonce: [u8; 32],
    /// Its signature, as it is in its `Verify`.
    pub signature: &'a [u8],
    /// What the account stores now, when that is not the identity: for an
    /// account whose key changes (Winternitz, XMSS), if it has advanced
    /// since it was created.
    pub current_key: Option<&'a [u8]>,
}

impl<'a> AdvanceEntry<'a> {
    /// A signer whose key is the one its account was created with.
    pub fn new(signer: AdvanceSigner<'a>, nonce: [u8; 32], signature: &'a [u8]) -> Self {
        Self {
            signer,
            nonce,
            signature,
            current_key: None,
        }
    }
}

/// Verify every signature of an advance: recompute the one message all
/// signers sign (it covers `valid_until`, every nonce and every next key),
/// then check each signature over it with its verifier program's own check.
/// Returns the message, which is the next nonce of every signer: of its
/// nonce account, or of its own account. Entries are in the advance's
/// order, and an account is listed once (`VectorError::ListedTwice`).
///
/// `slot` is the slot the transaction would land in. With it, a
/// `valid_until` before it is [`VerifyError::Expired`]; with `None`, expiry
/// is not checked.
///
/// Not checked, because it takes the chain: that a nonce account is past its
/// creation slot, that it belongs to the vector, that an account holds the
/// nonce given, and that it holds the `current_key` given.
///
/// `fee_payer` is as in [`advance_message`].
pub fn verify_advance(
    valid_until: Option<u64>,
    entries: &[AdvanceEntry],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    slot: Option<u64>,
) -> Result<[u8; 32], VerifyError> {
    if slot
        .zip(valid_until)
        .is_some_and(|(slot, last)| slot > last)
    {
        return Err(VerifyError::Expired);
    }
    let signers: Vec<(AdvanceSigner, [u8; 32])> = entries
        .iter()
        .map(|entry| (entry.signer, entry.nonce))
        .collect();
    let vectors: Vec<Address> = signers
        .iter()
        .map(|(signer, _)| find_vector_pda(signer.scheme, signer.identity).0)
        .collect();
    if (1..vectors.len()).any(|index| vectors[..index].contains(&vectors[index])) {
        return Err(VerifyError::Rejected(VectorError::ListedTwice as u32));
    }
    let message = advance_message(
        valid_until,
        &signers,
        pre_instructions,
        post_instructions,
        fee_payer,
    );

    for entry in entries {
        let signer = entry.signer;
        // As `Advance`: a next key is as long as the identity, and never
        // over a nonce account.
        let next_key = (!signer.next_key.is_empty()).then_some(signer.next_key);
        if next_key.is_some_and(|next_key| next_key.len() != signer.identity.len()) {
            return Err(VerifyError::MalformedSignature);
        }
        if next_key.is_some() && signer.nonce_account.is_some() {
            return Err(VerifyError::Rejected(VectorError::KeyRotates as u32));
        }

        // The key as on chain: 8-byte aligned, where a verifier may read it
        // in place.
        let key = entry.current_key.unwrap_or(signer.identity);
        let mut aligned = vec![0u64; key.len().div_ceil(8)];
        // SAFETY: any `u64` buffer is a valid byte buffer of 8 times its length.
        let aligned = unsafe {
            core::slice::from_raw_parts_mut(aligned.as_mut_ptr().cast::<u8>(), key.len())
        };
        aligned.copy_from_slice(key);

        let checked = Entry {
            message: &message,
            next_key,
            signature: entry.signature,
        };
        (signer.scheme.verify)(aligned, &checked).map_err(|error| match error {
            ProgramError::MissingRequiredSignature => VerifyError::SignatureInvalid,
            ProgramError::InvalidAccountData => VerifyError::InvalidIdentity,
            ProgramError::Custom(code) => VerifyError::Rejected(code),
            _ => VerifyError::MalformedSignature,
        })?;
    }
    Ok(message)
}
