//! The program's own errors, returned as `ProgramError::Custom(code)`.
//! Every other failure is a `ProgramError` in its standard meaning: a bad
//! signature, for one, is `MissingRequiredSignature`.

use pinocchio::error::ProgramError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "idl", derive(codama::CodamaErrors))]
#[repr(u32)]
pub enum VectorError {
    /// `Advance` or `Passthrough` ran inside another instruction. They read
    /// the transaction's top-level instructions, so they run only there.
    #[cfg_attr(
        feature = "idl",
        codama(error("Advance or Passthrough ran inside another instruction"))
    )]
    NotTopLevel,
    /// `Passthrough`: no `Advance` comes earlier, or the first one does not
    /// list a signer.
    #[cfg_attr(feature = "idl", codama(error("No earlier Advance lists this signer")))]
    NotAdvanced,
    /// `Advance` or `CloseNonce`: the nonce account belongs to another vector.
    #[cfg_attr(
        feature = "idl",
        codama(error("The nonce account belongs to another vector account"))
    )]
    ForeignNonce,
    /// `Advance` or `CloseNonce`: the nonce account was created in this slot.
    /// It signs and closes from the next.
    #[cfg_attr(
        feature = "idl",
        codama(error("The nonce account was created in this slot"))
    )]
    FreshNonce,
    /// `Close` or `Migrate`: the vector account was created or migrated in
    /// this slot. It closes and migrates from the next.
    #[cfg_attr(
        feature = "idl",
        codama(error("The vector account was created or migrated in this slot"))
    )]
    FreshVector,
    /// `Advance`: the transaction's `valid_until` slot has passed.
    #[cfg_attr(
        feature = "idl",
        codama(error("The slot the transaction was valid until has passed"))
    )]
    Expired,
    /// `Advance`: an account is listed twice.
    #[cfg_attr(feature = "idl", codama(error("An account is listed twice")))]
    ListedTwice,
}

// A verifier's errors, which reach clients as Vector's, start above these.
const _: () = assert!((VectorError::ListedTwice as u32) < vector_interface::CUSTOM_ERRORS);

impl From<VectorError> for ProgramError {
    fn from(error: VectorError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
