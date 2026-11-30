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
    /// Winternitz: the next key is the key that just signed.
    KeyReused,
    /// XMSS: the signature's leaf has signed before.
    LeafUsed,
    /// XMSS: the tree's last leaf signed, and the key was not replaced.
    TreeExhausted,
    /// `Advance` or `Close`: the nonce account belongs to another vector.
    ForeignNonce,
    /// A Winternitz or XMSS vector: `InitializeNonce`, as it signs over its
    /// own nonce only (two nonces in flight would be two signatures by one
    /// key); `Close`, or `Withdraw` of every lamport, as the account stays
    /// (created again, it would start over at its first key, which has
    /// signed).
    KeyRotates,
    /// `Advance` or `Close`: the nonce account was created in this slot. It
    /// signs and closes from the next, so it is never created again at a
    /// nonce it held.
    FreshNonce,
    /// `Close`, or `Withdraw` of every lamport: the vector account was created
    /// in this slot. It can only be removed in a later slot, so it is never
    /// created again at a nonce it held.
    FreshVector,
    /// `Advance`: the transaction's `valid_until` slot has passed.
    Expired,
}

impl From<VectorError> for ProgramError {
    fn from(error: VectorError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
