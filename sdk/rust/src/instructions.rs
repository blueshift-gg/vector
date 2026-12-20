//! Vector's own instructions, for an account to run on itself through
//! [`execute`](crate::execute), and the one that opens a nonce account.

use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use crate::{VectorInstruction, ID};

/// Build an `initialize_nonce` instruction: make `nonce_account` a nonce
/// account of `vector`. It signs from the next slot.
/// Put it after the System `create_account` that creates the account,
/// assigned to the program with [`NonceAccount::LEN`](crate::NonceAccount)
/// bytes; the nonce account signs both.
///
/// Accounts: `[nonce_account(signer, writable), vector]`. Data:
/// `[VectorInstruction::InitializeNonce]`.
pub fn create_initialize_nonce_instruction(
    nonce_account: &Address,
    vector: &Address,
) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(*nonce_account, true),
            AccountMeta::new_readonly(*vector, false),
        ],
        data: vec![VectorInstruction::InitializeNonce as u8],
    }
}

/// Build a `close`: every lamport of the vector account goes to `close_to`,
/// and it is removed. Run it through [`execute`](crate::execute), as the
/// account.
///
/// The address derives from the key the account was created with, so after
/// a close whoever holds that key can create it again, migrated or not, and
/// take what still names it. Before closing, empty the system account, close
/// the nonce accounts and revoke every authority that names either address:
/// most of all when the account migrated away from a key that leaked.
pub fn create_close_instruction(vector: &Address, close_to: &Address) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(*vector, true),
            AccountMeta::new(*close_to, false),
        ],
        data: vec![VectorInstruction::Close as u8],
    }
}

/// Build a `close_nonce`, like [`create_close_instruction`], for one of the
/// vector's nonce accounts.
pub fn create_close_nonce_instruction(
    vector: &Address,
    nonce_account: &Address,
    close_to: &Address,
) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new_readonly(*vector, true),
            AccountMeta::new(*nonce_account, false),
            AccountMeta::new(*close_to, false),
        ],
        data: vec![VectorInstruction::CloseNonce as u8],
    }
}

/// Build a `withdraw`: `lamports` of the vector account, above its rent, go to
/// `receiver`. Run it through [`execute`](crate::execute), as the account.
pub fn create_withdraw_instruction(
    vector: &Address,
    receiver: &Address,
    lamports: u64,
) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(*vector, true),
            AccountMeta::new(*receiver, false),
        ],
        data: [
            &[VectorInstruction::Withdraw as u8][..],
            &lamports.to_le_bytes(),
        ]
        .concat(),
    }
}
