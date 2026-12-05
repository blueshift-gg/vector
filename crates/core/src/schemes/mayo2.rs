//! MAYO-2 (NIST Round 3). The identity is the 2,928-byte compact public key.
//! Sign with an external MAYO-2 signer, such as the `mayo` crate.
//!
//! The account holds the compact key and its ~120 KB prepared form, which
//! the program expands as the account grows: twelve `initialize`
//! instructions, about 7M compute units in all, so registration spans
//! several transactions ([`create_initialize_mayo2`]). The account signs
//! only once the last of them lands.

use solana_address::Address;
use solana_instruction::Instruction;

use crate::instructions::remaining_initialize_instructions;
use crate::scheme::Scheme;

/// MAYO-2. The identity is the compact public key; the account also holds
/// its prepared form.
pub const MAYO2: Scheme = Scheme::of::<vector::schemes::mayo2::Mayo2>();

/// `initialize` instructions per registration transaction: what fits a
/// 1.4M compute-unit budget, with room to spare.
pub const MAYO2_INITIALIZE_PER_TRANSACTION: usize = 2;

/// Create a MAYO-2 account: the `initialize` instructions, grouped into
/// transactions to send in order, each with a 1.4M compute-unit limit. The
/// first carries the key (a V1 transaction: 2,930 bytes of instruction
/// data).
///
/// Anyone can send these too, so one of them can find the account already
/// created, or complete, and fail. Then read the account and carry on with
/// [`resume_initialize_mayo2`].
pub fn create_initialize_mayo2(
    payer: &Address,
    public_key: &[u8; MAYO2.identity_len],
) -> Vec<Vec<Instruction>> {
    resume_initialize_mayo2(payer, public_key, 0)
}

/// The rest of [`create_initialize_mayo2`] for an account whose data is
/// `data_len` bytes (0 if it does not exist yet), grouped the same way.
/// Nothing for a complete account.
pub fn resume_initialize_mayo2(
    payer: &Address,
    public_key: &[u8; MAYO2.identity_len],
    data_len: usize,
) -> Vec<Vec<Instruction>> {
    remaining_initialize_instructions(payer, &MAYO2, public_key, data_len)
        .chunks(MAYO2_INITIALIZE_PER_TRANSACTION)
        .map(<[Instruction]>::to_vec)
        .collect()
}
