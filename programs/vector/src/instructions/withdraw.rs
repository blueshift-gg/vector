use pinocchio::{
    error::ProgramError,
    sysvars::{clock::Clock, Sysvar},
    AccountView, ProgramResult,
};

use crate::{error::VectorError, state::VectorAccount};

/// # Withdraw
///
/// Send lamports from the account to the receiver. A withdrawal leaves it
/// rent-exempt or empty, and the runtime removes it when empty.
///
/// Emptying is refused in the creation slot: the first nonce is derived from
/// the slot's hash, so a re-created account repeats a nonce. It is refused
/// for a Winternitz or XMSS account in any slot: the address is its first
/// key's, so a re-created account starts over at a key that has signed.
///
/// It only runs inside a `Passthrough`, which is what makes the account a
/// signer. The owner's signature on the `Advance` covers it.
///
/// Accounts:
///
/// 1. vector:      [signer, mut]
/// 2. receiver:    [mut]
///
/// Parameters:
///
/// - lamports: u64
///
/// Account Checks:
/// - Vector: signer, and a complete vector account of the program
pub struct Withdraw<'a> {
    vector: &'a mut AccountView,
    receiver: &'a mut AccountView,
    lamports: u64,
    /// The scheme's key changes, so the account must not close.
    rotates: bool,
}

impl<'a> TryFrom<(&'a [u8], &'a mut [AccountView])> for Withdraw<'a> {
    type Error = ProgramError;

    fn try_from((data, accounts): (&'a [u8], &'a mut [AccountView])) -> Result<Self, Self::Error> {
        let [vector, receiver] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        // Account Checks: the runtime refuses to debit an account the
        // program does not own, or to change the lamports an instruction
        // holds in total, so a receiver that is the vector fails.
        if !vector.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }

        // Only a vector account is the vector's to spend. A nonce account is
        // the program's too, and its keypair can sign: it is not a vector.
        let (scheme, _) = VectorAccount::load(vector)?;

        let lamports = u64::from_le_bytes(
            data.try_into()
                .map_err(|_| ProgramError::InvalidInstructionData)?,
        );

        Ok(Self {
            vector,
            receiver,
            lamports,
            rotates: scheme.next_key_len != 0,
        })
    }
}

impl<'a> Withdraw<'a> {
    pub const DISCRIMINATOR: &'a u8 = &3;

    pub fn process(&mut self) -> ProgramResult {
        let remaining = self
            .vector
            .lamports()
            .checked_sub(self.lamports)
            .ok_or(ProgramError::InsufficientFunds)?;
        if remaining == 0 {
            let (_, header) = VectorAccount::load(self.vector)?;
            if header.created() >= Clock::get()?.slot {
                return Err(VectorError::FreshVector.into());
            }
            if self.rotates {
                return Err(VectorError::KeyRotates.into());
            }
        }
        let received = self
            .receiver
            .lamports()
            .checked_add(self.lamports)
            .ok_or(ProgramError::ArithmeticOverflow)?;
        self.vector.set_lamports(remaining);
        self.receiver.set_lamports(received);

        Ok(())
    }
}
