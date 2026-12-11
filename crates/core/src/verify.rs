//! Check `advance` signatures offline with each verifier program's own
//! check, so it cannot disagree with the chain.

use pinocchio::error::ProgramError;
use solana_address::Address;
use solana_instruction::Instruction;

use crate::digest::{advance_message, signer_digest};
use crate::instructions::AdvanceSigner;
use crate::scheme::{expiry, find_vector_pda, signed_nonce, Entry, VectorError};

/// Why an offline check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The identity is not a key its verifier can read.
    InvalidIdentity,
    /// The signature is not one the scheme can read.
    MalformedSignature,
    /// The signature does not verify over the recomputed digest.
    SignatureInvalid,
    /// The advance's `valid_until` is before the slot checked against.
    Expired,
    /// The signer lists a nonce account but is given a vector's own nonce, or
    /// the other way around.
    NonceMismatch,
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
                "the signature does not verify over the recomputed advance digest: the signed \
                 payload differs from this instruction layout, nonce, or identity",
            ),
            VerifyError::Expired => f.write_str("the transaction's valid_until slot has passed"),
            VerifyError::NonceMismatch => f.write_str(
                "the signer lists a nonce account but is given none, or the other way around",
            ),
            VerifyError::Rejected(code) => {
                write!(f, "refused with custom error {code}")
            }
        }
    }
}

impl std::error::Error for VerifyError {}

/// The nonce a signature is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerNonce {
    /// The vector's own nonce.
    Vector([u8; 32]),
    /// A nonce account's nonce, and the vector's own that the signature takes
    /// in too: [`signed_nonce`] of the two.
    Account { account: [u8; 32], vector: [u8; 32] },
    /// What the signature is over already: [`signed_nonce`] of a nonce
    /// account's nonce, or a vector's own.
    Signed([u8; 32]),
}

impl SignerNonce {
    fn signed(&self) -> [u8; 32] {
        match self {
            SignerNonce::Vector(nonce) | SignerNonce::Signed(nonce) => *nonce,
            SignerNonce::Account { account, vector } => signed_nonce(account, vector),
        }
    }
}

/// One signer of an advance to check: who it is, the nonce it signed over,
/// and its signature.
#[derive(Clone, Copy, Debug)]
pub struct AdvanceEntry<'a> {
    /// The signer, as it is listed in the advance. If its
    /// [`nonce_account`](AdvanceSigner::nonce_account) is set, `nonce` must be
    /// [`SignerNonce::Account`] or [`SignerNonce::Signed`].
    pub signer: AdvanceSigner<'a>,
    /// What it signed over.
    pub nonce: SignerNonce,
    /// Its signature, as it is in its `Verify`.
    pub signature: &'a [u8],
    /// What the account stores now, when that is not the identity: for an
    /// account whose key changes (Winternitz, XMSS), if it has advanced
    /// since it was created.
    pub current_key: Option<&'a [u8]>,
}

impl<'a> AdvanceEntry<'a> {
    /// A signer of its own nonce, whose key is the one it was created with.
    pub fn new(signer: AdvanceSigner<'a>, nonce: SignerNonce, signature: &'a [u8]) -> Self {
        Self {
            signer,
            nonce,
            signature,
            current_key: None,
        }
    }
}

/// Verify every signature of an advance: recompute the one message all
/// signers approve (it covers `valid_until`), and for each entry its digest, then check its signature
/// as the program would. Returns each entry's digest, which is the next nonce
/// of its nonce account, or of its own account. Entries are in the advance's
/// order, and an account is listed once (`VectorError::ListedTwice`).
///
/// `slot` is the slot the transaction would land in. With it, a
/// `valid_until` before it is [`VerifyError::Expired`]; with `None`, expiry
/// is not checked.
///
/// Not checked, because it takes the chain: that a nonce account is past its
/// creation slot, that it belongs to the vector, that a vector holds the
/// nonce given, and that the account holds the `current_key` given.
///
/// `fee_payer` is as in [`advance_vector_digest`](crate::advance_vector_digest).
pub fn verify_advance(
    valid_until: u64,
    entries: &[AdvanceEntry],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    slot: Option<u64>,
) -> Result<Vec<[u8; 32]>, VerifyError> {
    if slot.is_some_and(|slot| slot > valid_until) {
        return Err(VerifyError::Expired);
    }
    let signers: Vec<AdvanceSigner> = entries.iter().map(|entry| entry.signer).collect();
    let vectors: Vec<Address> = signers
        .iter()
        .map(|signer| find_vector_pda(signer.scheme, signer.identity).0)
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

    entries
        .iter()
        .map(|entry| verify_entry(entry, &message))
        .collect()
}

/// [`verify_advance`] for one signer. `nonce` is what the signature is over:
/// the vector's own, or for a signer with a nonce account,
/// [`signed_nonce`] of it (use [`verify_advance`] and [`SignerNonce`] to have
/// that done for you). `valid_until` is the one it was signed with; expiry
/// itself is not checked. Returns the digest.
pub fn verify_advance_signature(
    signer: AdvanceSigner,
    nonce: &[u8; 32],
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    signature: &[u8],
    valid_until: Option<u64>,
) -> Result<[u8; 32], VerifyError> {
    let entry = AdvanceEntry::new(signer, SignerNonce::Signed(*nonce), signature);
    let digests = verify_advance(
        expiry(valid_until),
        &[entry],
        pre_instructions,
        post_instructions,
        fee_payer,
        None,
    )?;
    Ok(digests[0])
}

fn verify_entry(entry: &AdvanceEntry, message: &[u8; 32]) -> Result<[u8; 32], VerifyError> {
    let AdvanceEntry {
        signer,
        nonce,
        signature,
        current_key,
    } = *entry;

    let listed = signer.nonce_account.is_some();
    match nonce {
        SignerNonce::Vector(_) if listed => return Err(VerifyError::NonceMismatch),
        SignerNonce::Account { .. } if !listed => return Err(VerifyError::NonceMismatch),
        _ => {}
    }
    // As `Advance`: a next key is as long as the identity, and never over a
    // nonce account.
    let next_key = (!signer.next_key.is_empty()).then_some(signer.next_key);
    if next_key.is_some_and(|next_key| next_key.len() != signer.identity.len()) {
        return Err(VerifyError::MalformedSignature);
    }
    if next_key.is_some() && listed {
        return Err(VerifyError::Rejected(VectorError::KeyRotates as u32));
    }

    // The key as on chain: 8-byte aligned, where a verifier may read it in
    // place.
    let key = current_key.unwrap_or(signer.identity);
    let mut aligned = vec![0u64; key.len().div_ceil(8)];
    // SAFETY: any `u64` buffer is a valid byte buffer of 8 times its length.
    let aligned =
        unsafe { core::slice::from_raw_parts_mut(aligned.as_mut_ptr().cast::<u8>(), key.len()) };
    aligned.copy_from_slice(key);

    let (vector, _) = find_vector_pda(signer.scheme, signer.identity);
    let digest = signer_digest(message, &nonce.signed(), &vector, signer.next_key);
    let entry = Entry {
        digest: &digest,
        next_key,
        signature,
    };
    (signer.scheme.verify)(aligned, &entry).map_err(refused)?;
    Ok(digest)
}

/// Why a verifier refused a signature.
fn refused(error: ProgramError) -> VerifyError {
    match error {
        ProgramError::MissingRequiredSignature => VerifyError::SignatureInvalid,
        ProgramError::InvalidAccountData => VerifyError::InvalidIdentity,
        ProgramError::Custom(code) => VerifyError::Rejected(code),
        _ => VerifyError::MalformedSignature,
    }
}
