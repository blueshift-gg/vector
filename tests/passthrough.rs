//! Where a `Passthrough` finds its `Advance`, and who it signs as.

use crate::keys::Owner;
use ed25519_dalek::SigningKey;
use mollusk_svm::{
    program::keyed_account_for_system_program, result::types::TransactionProgramResult,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{error::InstructionError, Instruction};
use solana_program_error::ProgramError;
use solana_system_interface::instruction::{assign, transfer};
use vector_signer::{create_withdraw_instruction, execute, Options, VectorError};

use crate::common::{
    account_len, build_vector_account, mollusk, passthrough, process_transaction, NONCE,
};
use crate::keys::{ed25519, ed25519_pubkey, ED25519};

struct World {
    key: SigningKey,
    vector: Address,
    system: Address,
    receiver: Address,
    accounts: Vec<(Address, Account)>,
}

impl World {
    fn new() -> Self {
        let key = SigningKey::from_bytes(&[3; 32]);
        let identity = ed25519_pubkey(&key);
        let signer = ed25519(&key);
        let (vector, system) = (signer.account.address(), signer.account.system_address());
        let receiver = Address::new_unique();
        let rent = mollusk()
            .sysvars
            .rent
            .minimum_balance(account_len(&identity));
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let accounts = vec![
            (
                vector,
                build_vector_account(NONCE, &ED25519, &identity, rent + 5_000_000, &identity),
            ),
            (system, Account::new(7_000_000, 0, &system_program)),
            (receiver, Account::new(1_000_000, 0, &system_program)),
            (system_program, system_program_account),
        ];
        Self {
            key,
            vector,
            system,
            receiver,
            accounts,
        }
    }

    /// A `Passthrough` running `instructions` as the key's accounts.
    fn passthrough(&self, instructions: &[Instruction]) -> Instruction {
        passthrough(&mut [ed25519(&self.key).at(NONCE)], instructions)
    }

    /// Sign `transaction` with the advance, its `Verify` and then the
    /// `Advance`, inserted at `advance_index`, and run it. What followed is
    /// then one instruction further than it was.
    fn run(
        &self,
        transaction: Vec<Instruction>,
        advance_index: usize,
    ) -> (TransactionProgramResult, Vec<(Address, Account)>) {
        let (before, after) = transaction.split_at(advance_index);
        let options = Options {
            before,
            after,
            valid_until: None,
        };
        let mut signer = ed25519(&self.key);
        let signers = &mut [signer.at(NONCE)];
        let executed = execute(signers, &Address::new_unique(), &[], &options).unwrap();
        let result = process_transaction(&mollusk(), &executed.instructions, &self.accounts, &[]);
        if result.program_result == TransactionProgramResult::Success {
            println!(
                "ed25519 advance + passthrough at {advance_index}: {} CUs",
                result.compute_units_consumed
            );
        }
        (result.program_result, result.resulting_accounts)
    }

    fn lamports(accounts: &[(Address, Account)], address: &Address) -> u64 {
        accounts
            .iter()
            .find(|(key, _)| key == address)
            .unwrap()
            .1
            .lamports
    }
}

#[test]
fn system_passthrough_signs_as_the_system_pda() {
    let world = World::new();
    let pay = transfer(&world.system, &world.receiver, 4_000_000);
    let system_passthrough = world.passthrough(&[pay]);
    let (result, accounts) = world.run(vec![system_passthrough], 0);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(World::lamports(&accounts, &world.system), 3_000_000);
    assert_eq!(World::lamports(&accounts, &world.receiver), 5_000_000);

    // The account itself cannot pay through the System program: the
    // program owns it.
    let as_vector = transfer(&world.vector, &world.receiver, 4_000_000);
    let passthrough = world.passthrough(&[as_vector]);
    let (result, _) = world.run(vec![passthrough], 0);
    assert!(matches!(result, TransactionProgramResult::Failure(2, _)));

    // Another system account does not sign.
    let other = Address::new_unique();
    let mut wrong = world.passthrough(&[transfer(&world.system, &world.receiver, 1)]);
    for meta in &mut wrong.accounts {
        if meta.pubkey == world.system {
            meta.pubkey = other;
        }
    }
    let mut world = world;
    world
        .accounts
        .push((other, Account::new(1_000_000, 0, &Address::default())));
    let (result, accounts) = world.run(vec![wrong], 0);
    assert_eq!(
        result,
        TransactionProgramResult::UnknownError(2, InstructionError::PrivilegeEscalation)
    );
    assert_eq!(World::lamports(&accounts, &other), 1_000_000);
}

/// The system PDA stays the System program's. The System program assigns it
/// to any program if asked, this one included, so `Passthrough` refuses it
/// afterwards. The vector account is Vector's, so the runtime refuses the
/// System program's change of its owner. Each leaves both where they were.
#[test]
fn passthrough_keeps_the_system_pda_the_system_programs() {
    let world = World::new();
    let thief = Address::new_unique();
    for (account, owner, refused) in [
        (
            world.system,
            thief,
            TransactionProgramResult::Failure(2, ProgramError::IllegalOwner),
        ),
        (
            world.system,
            vector_signer::ID,
            TransactionProgramResult::Failure(2, ProgramError::IllegalOwner),
        ),
        (
            world.vector,
            thief,
            TransactionProgramResult::UnknownError(2, InstructionError::ModifiedProgramId),
        ),
    ] {
        let given = world.passthrough(&[assign(&account, &owner)]);
        let (result, accounts) = world.run(vec![given], 0);
        assert_eq!(result, refused);
        assert_eq!(accounts, world.accounts);
    }
}

/// An account signs an instruction only where the signed transaction marks
/// it a signer. One that also signs another instruction gives this one no
/// signature: here the System program refuses a transfer from the system PDA,
/// listed as no signer, and nothing moves.
#[test]
fn passthrough_signs_only_where_the_transaction_says() {
    let world = World::new();
    let mut unsigned = transfer(&world.system, &world.receiver, 4_000_000);
    unsigned.accounts[0].is_signer = false;
    let passthrough = world.passthrough(&[transfer(&world.system, &world.receiver, 1), unsigned]);
    let (result, accounts) = world.run(vec![passthrough], 0);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(accounts, world.accounts);
}

#[test]
fn passthrough_signs_as_the_account_and_its_system_pda_at_once() {
    let world = World::new();
    let both = world.passthrough(&[
        create_withdraw_instruction(&world.vector, &world.receiver, 1_000_000),
        transfer(&world.system, &world.receiver, 4_000_000),
    ]);
    let (result, accounts) = world.run(vec![both], 0);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(World::lamports(&accounts, &world.system), 3_000_000);
    assert_eq!(World::lamports(&accounts, &world.receiver), 6_000_000);
}

#[test]
fn passthrough_needs_an_earlier_advance_listing_the_account() {
    let world = World::new();
    let receiver = world.receiver;
    let withdraw = |mut signer: Owner| {
        let withdraw = create_withdraw_instruction(&signer.account.address(), &receiver, 1_000_000);
        passthrough(&mut [signer.at(NONCE)], &[withdraw])
    };

    // Something before the `Advance`, as a wallet may add.
    let before = transfer(&world.receiver, &world.receiver, 0);
    let (result, accounts) = world.run(vec![before, withdraw(ed25519(&world.key))], 1);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(World::lamports(&accounts, &world.receiver), 2_000_000);

    // The `Advance` comes after.
    let (result, accounts) = world.run(vec![withdraw(ed25519(&world.key))], 1);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(0, VectorError::NotAdvanced.into())
    );
    assert_eq!(accounts, world.accounts);

    // The `Advance` lists another account.
    let other_key = SigningKey::from_bytes(&[4; 32]);
    let other = ed25519_pubkey(&other_key);
    let mut world = world;
    world.accounts.push((
        ed25519(&other_key).account.address(),
        build_vector_account(NONCE, &ED25519, &other, 5_000_000, &other),
    ));
    let (result, accounts) = world.run(vec![withdraw(ed25519(&other_key))], 0);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, VectorError::NotAdvanced.into())
    );
    assert_eq!(accounts, world.accounts);
}

/// An instruction names the accounts that sign by index, once each and in
/// order, so its data has one encoding.
#[test]
fn passthrough_refuses_a_signer_index_out_of_order_or_past_the_accounts() {
    let world = World::new();
    let pass = world.passthrough(&[transfer(&world.system, &world.receiver, 1)]);
    // Two accounts, of which the first signs.
    assert_eq!(&pass.data[4..7], &[2, 1, 0]);
    assert_eq!(
        world.run(vec![pass.clone()], 0).0,
        TransactionProgramResult::Success
    );
    for change in [
        |data: &mut Vec<u8>| data[6] = 2,
        |data: &mut Vec<u8>| {
            data[5] = 2;
            data.insert(7, 0);
        },
    ] {
        let mut changed = pass.clone();
        change(&mut changed.data);
        assert_eq!(
            world.run(vec![changed], 0).0,
            TransactionProgramResult::Failure(2, ProgramError::InvalidInstructionData)
        );
    }
}

/// Everything is on the stack: at most 16 signers, the runtime's limit for
/// one call, and 64 accounts in one instruction.
#[test]
fn passthrough_limits() {
    let world = World::new();
    let withdraw = create_withdraw_instruction(&world.vector, &world.receiver, 1_000_000);

    // The one signer, 17 times.
    let mut too_many_signers = world.passthrough(&[withdraw]);
    let vector = too_many_signers.accounts[1].clone();
    too_many_signers
        .accounts
        .splice(1..2, std::iter::repeat_n(vector, 17));
    too_many_signers
        .data
        .splice(1..3, [&[17][..], &[0; 17]].concat());
    let (result, _) = world.run(vec![too_many_signers], 0);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, ProgramError::InvalidArgument)
    );

    let mut passthrough = world.passthrough(&[transfer(&world.system, &world.receiver, 1)]);
    let last = passthrough.accounts.last().unwrap().clone();
    passthrough.accounts.extend(std::iter::repeat_n(last, 63));
    // After the instruction, its one signer and the one instruction.
    passthrough.data[4] = 65;
    let (result, _) = world.run(vec![passthrough], 0);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, ProgramError::InvalidArgument)
    );
}
