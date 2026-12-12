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
    /// `Advance` or `CloseNonce`: the nonce account belongs to another vector.
    ForeignNonce,
    /// `Advance` or `CloseNonce`: the nonce account was created in this slot.
    /// `NonceAccount::borrow` says why it waits for the next.
    FreshNonce,
    /// `Close`: the vector account was created in this slot. `Close` says why
    /// it waits for the next.
    FreshVector,
    /// `Advance`: the transaction's `valid_until` slot has passed.
    Expired,
    /// `Advance`: an account is listed twice.
    ListedTwice,
}

impl From<VectorError> for ProgramError {
    fn from(error: VectorError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
