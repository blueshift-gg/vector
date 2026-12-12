//! Where a `Passthrough` finds its `Advance`, and who it signs as.

use ed25519_dalek::SigningKey;
use mollusk_svm::{
    program::keyed_account_for_system_program, result::types::TransactionProgramResult,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_system_interface::instruction::transfer;
use solana_vector_sdk::{
    create_passthrough_instruction, create_withdraw_instruction, find_system_pda, find_vector_pda,
    PassthroughSigner, VectorError,
};

use crate::common::{
    account_len, build_vector_account, mollusk, process_transaction, sign_ed25519_advance, NONCE,
};
use crate::keys::{ed25519_pubkey, ED25519};

struct World {
    key: SigningKey,
    identity: [u8; 32],
    vector: Address,
    system: Address,
    receiver: Address,
    accounts: Vec<(Address, Account)>,
}

impl World {
    fn new() -> Self {
        let key = SigningKey::from_bytes(&[3; 32]);
        let identity = ed25519_pubkey(&key);
        let (vector, _) = find_vector_pda(&ED25519, &identity);
        let (system, _) = find_system_pda(&vector);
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
            identity,
            vector,
            system,
            receiver,
            accounts,
        }
    }

    /// Sign `transaction` with the advance, its `Verify` and then the
    /// `Advance`, inserted at `advance_index`, and run it. What followed is
    /// then one instruction further than it was.
    fn run(
        &self,
        mut transaction: Vec<Instruction>,
        advance_index: usize,
    ) -> (TransactionProgramResult, Vec<(Address, Account)>) {
        let (pre, post) = transaction.split_at(advance_index);
        let advance = sign_ed25519_advance(&self.key, &NONCE, pre, post, None, None);
        transaction.splice(advance_index..advance_index, advance);
        let result = process_transaction(
            &mollusk(),
            &transaction.iter().collect::<Vec<_>>(),
            &self.accounts,
            &[],
        );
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
    let system_passthrough = create_passthrough_instruction(
        &[PassthroughSigner::system(&ED25519, &world.identity)],
        &[pay],
    );
    let (result, accounts) = world.run(vec![system_passthrough], 0);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(World::lamports(&accounts, &world.system), 3_000_000);
    assert_eq!(World::lamports(&accounts, &world.receiver), 5_000_000);

    // The account itself cannot pay through the System program: the
    // program owns it.
    let mut as_vector = transfer(&world.vector, &world.receiver, 4_000_000);
    as_vector.accounts[0].is_signer = false;
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &world.identity)],
        &[as_vector],
    );
    let (result, _) = world.run(vec![passthrough], 0);
    assert!(matches!(result, TransactionProgramResult::Failure(2, _)));

    // Another system account does not sign.
    let other = Address::new_unique();
    let mut stolen = transfer(&other, &world.receiver, 1);
    stolen.accounts[0].is_signer = false;
    let wrong = create_passthrough_instruction(
        &[PassthroughSigner::system(&ED25519, &world.identity)],
        &[stolen],
    );
    let mut world = world;
    world
        .accounts
        .push((other, Account::new(1_000_000, 0, &Address::default())));
    let (result, accounts) = world.run(vec![wrong], 0);
    assert!(matches!(result, TransactionProgramResult::Failure(2, _)));
    assert_eq!(World::lamports(&accounts, &other), 1_000_000);
}

#[test]
fn passthrough_signs_as_the_account_and_its_system_pda_at_once() {
    let world = World::new();
    let both = create_passthrough_instruction(
        &[
            PassthroughSigner::vector(&ED25519, &world.identity),
            PassthroughSigner::system(&ED25519, &world.identity),
        ],
        &[
            create_withdraw_instruction(
                &find_vector_pda(&ED25519, &world.identity).0,
                &world.receiver,
                1_000_000,
            ),
            transfer(&world.system, &world.receiver, 4_000_000),
        ],
    );
    let (result, accounts) = world.run(vec![both], 0);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(World::lamports(&accounts, &world.system), 3_000_000);
    assert_eq!(World::lamports(&accounts, &world.receiver), 6_000_000);
}

#[test]
fn passthrough_needs_an_earlier_advance_listing_the_account() {
    let world = World::new();
    let receiver = world.receiver;
    let withdraw = |identity: &[u8]| {
        create_passthrough_instruction(
            &[PassthroughSigner::vector(&ED25519, identity)],
            &[create_withdraw_instruction(
                &find_vector_pda(&ED25519, identity).0,
                &receiver,
                1_000_000,
            )],
        )
    };

    // Something before the `Advance`, as a wallet may add.
    let before = transfer(&world.receiver, &world.receiver, 0);
    let (result, accounts) = world.run(vec![before, withdraw(&world.identity)], 1);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(World::lamports(&accounts, &world.receiver), 2_000_000);

    // The `Advance` comes after.
    let (result, accounts) = world.run(vec![withdraw(&world.identity)], 1);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(0, VectorError::NotAdvanced.into())
    );
    assert_eq!(accounts, world.accounts);

    // The `Advance` lists another account.
    let other = ed25519_pubkey(&SigningKey::from_bytes(&[4; 32]));
    let (vector, _) = find_vector_pda(&ED25519, &other);
    let mut world = world;
    world.accounts.push((
        vector,
        build_vector_account(NONCE, &ED25519, &other, 5_000_000, &other),
    ));
    let (result, accounts) = world.run(vec![withdraw(&other)], 0);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, VectorError::NotAdvanced.into())
    );
    assert_eq!(accounts, world.accounts);
}

/// Everything is on the stack: at most 16 signers, the runtime's limit for
/// one call, and 64 accounts in one instruction.
#[test]
fn passthrough_limits() {
    let world = World::new();
    let signer = PassthroughSigner::vector(&ED25519, &world.identity);
    let withdraw = create_withdraw_instruction(
        &find_vector_pda(&ED25519, &world.identity).0,
        &world.receiver,
        1_000_000,
    );

    // One signer more than the builder takes.
    let mut too_many_signers = create_passthrough_instruction(&[signer; 16], &[withdraw]);
    too_many_signers.data[1] = 17;
    too_many_signers.data.insert(2, 0);
    let vector = too_many_signers.accounts[1].clone();
    too_many_signers.accounts.insert(1, vector);
    let (result, _) = world.run(vec![too_many_signers], 0);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, ProgramError::InvalidArgument)
    );

    let mut too_many_accounts = transfer(&world.system, &world.receiver, 1);
    too_many_accounts
        .accounts
        .resize(65, too_many_accounts.accounts[1].clone());
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::system(&ED25519, &world.identity)],
        &[too_many_accounts],
    );
    let (result, _) = world.run(vec![passthrough], 0);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, ProgramError::InvalidArgument)
    );
}
