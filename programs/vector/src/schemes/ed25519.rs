use brine_ed25519::verify_prehashed;
use pinocchio::error::ProgramError;
use solana_address::{bytes_are_curve_point, Address};
use solana_sha512_hasher::hashv;

use crate::scheme::{write, SigningScheme};

/// Ed25519. A signature is the 64-byte `(R, s)`.
#[repr(C)]
pub struct Ed25519 {
    public_key: Address,
}

unsafe impl SigningScheme for Ed25519 {
    const ID: u8 = 1;
    type Key = Address;
    type Signature = [u8; 64];
    type NextKey = [u8; 0];

    fn initialize(key: &Address, identity: &mut [u8]) -> Result<(), ProgramError> {
        if !bytes_are_curve_point(key) {
            return Err(ProgramError::InvalidInstructionData);
        }
        write(identity, key.as_array())
    }

    fn advance(
        &mut self,
        digest: &[u8; 32],
        signature: &[u8; 64],
        _next_key: &[u8; 0],
    ) -> Result<(), ProgramError> {
        // The challenge `SHA512(R || A || digest)`, by syscall.
        let r = signature
            .first_chunk::<32>()
            .ok_or(ProgramError::InvalidInstructionData)?;
        let challenge = hashv(&[r, self.public_key.as_ref(), digest]).to_bytes();
        verify_prehashed(&self.public_key, signature, &challenge)
            .map_err(|_| ProgramError::MissingRequiredSignature)
    }
}
