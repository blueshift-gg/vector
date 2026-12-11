//! The program's own errors, returned as `ProgramError::Custom(code)`.
//! Every other failure is a `ProgramError` in its standard meaning: a bad
//! signature, for one, is `MissingRequiredSignature`.

use pinocchio::error::ProgramError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VectorError {
    /// `Advance` or `Passthrough` ran inside another instruction. They read
    /// the transaction's top-level instructions, so they run only there.
    NotTopLevel,
    /// `Passthrough`: no `Advance` comes earlier, or the first one does not
    /// list a signer.
    NotAdvanced,
    /// `Advance` or `Close`: the nonce account belongs to another vector.
    ForeignNonce,
    /// `Advance`: an account whose key changes (Winternitz, XMSS) signs
    /// over a nonce account. A key that signs once signs over the account's
    /// own nonce.
    KeyRotates,
    /// `Advance` or `Close`: the nonce account was created in this slot. It
    /// signs and closes from the next, so it is never created again at a
    /// nonce it held.
    FreshNonce,
    /// `Close`: the vector account was created in this slot. It closes from
    /// the next, so an account closed and created again never starts from a
    /// nonce it held before.
    FreshVector,
    /// `Advance`: the transaction's `valid_until` slot has passed.
    Expired,
    /// `Advance`: an account is listed twice. It signs the transaction once.
    ListedTwice,
}

impl From<VectorError> for ProgramError {
    fn from(error: VectorError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
