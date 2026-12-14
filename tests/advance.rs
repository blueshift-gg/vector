//! `Advance` takes only the `Verify`s that are about this account, this
//! verifier and this transaction. It checks no signature itself, so each test
//! here is a way to have it take another.

use ed25519_dalek::{Signer, SigningKey};
use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check},
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_system_interface::instruction::transfer;
use vector_signer::{
    create_close_instruction, create_withdraw_instruction, execute, find_vector_pda, Options,
    VectorError, VectorSigner,
};

use crate::common::{at, build_vector_account, passthrough, process_transaction, NONCE};
use crate::keys::{ed25519, ed25519_pubkey, ED25519, SECP256K1};

/// A funded Ed25519 vector, created in slot 0.
struct World {
    key: SigningKey,
    identity: [u8; 32],
    receiver: Address,
    accounts: Vec<(Address, Account)>,
}

impl World {
    fn new() -> Self {
        let key = SigningKey::from_bytes(&[9; 32]);
        let identity = ed25519_pubkey(&key);
        let vector = ed25519(&key).address();
        let receiver = Address::new_unique();
        let accounts = vec![
            (
                vector,
                build_vector_account(NONCE, &ED25519, &identity, 10_000_000_000, &identity),
            ),
            (receiver, Account::new(1_000_000, 0, &Address::default())),
        ];
        Self {
            key,
            identity,
            receiver,
            accounts,
        }
    }

    fn passthrough(&self, instruction: Instruction) -> Instruction {
        passthrough(&[ed25519(&self.key).at(NONCE)], &[instruction])
    }

    fn close(&self) -> Instruction {
        self.passthrough(create_close_instruction(
            &self.accounts[0].0,
            &self.receiver,
        ))
    }

    /// The instructions before, `[Verify, Advance]` and those after, signed
    /// by `signer` over `NONCE`.
    fn signed_by(&self, mut signer: VectorSigner, options: &Options) -> Vec<Instruction> {
        let payer = Address::new_unique();
        let executed = execute(&mut [signer.at(NONCE)], &payer, &[], options);
        executed.unwrap().instructions
    }

    /// `[Verify, Advance]` and `after`, signed by the key.
    fn signed(&self, after: &[Instruction]) -> Vec<Instruction> {
        let options = Options {
            after,
            ..Options::default()
        };
        self.signed_by(ed25519(&self.key), &options)
    }

    /// Run `transaction` over `accounts` in slot 1. A failure changes
    /// nothing.
    fn run(
        &self,
        transaction: &[Instruction],
        accounts: &[(Address, Account)],
    ) -> TransactionProgramResult {
        let result = process_transaction(&at(1), transaction, accounts, &[]);
        if result.program_result != TransactionProgramResult::Success {
            assert_eq!(result.resulting_accounts, accounts);
        }
        result.program_result
    }
}

#[test]
fn a_key_signs_the_prefix_and_never_the_bare_message() {
    let world = World::new();
    let close = world.close();
    let mollusk = at(1);

    let good = world.signed(std::slice::from_ref(&close));
    process_transaction(&mollusk, &good, &world.accounts, &[Check::success()]);

    // What a login challenge would have the key sign: 32 bytes, no prefix.
    let signer = VectorSigner::new(ED25519, &world.identity, 64, |digest| {
        Ok(world.key.sign(digest).to_vec())
    });
    let options = Options {
        after: &[close],
        ..Options::default()
    };
    let bare = world.signed_by(signer, &options);
    process_transaction(
        &mollusk,
        &bare,
        &world.accounts,
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );
}

#[test]
fn a_vector_closes_after_the_slot_it_was_created_in() {
    let world = World::new();
    let close = world.close();
    let transaction = world.signed(&[close]);

    // Created in slot 0.
    process_transaction(
        &at(0),
        &transaction,
        &world.accounts,
        &[Check::err(VectorError::FreshVector.into())],
    );
    process_transaction(&at(1), &transaction, &world.accounts, &[Check::success()]);
}

/// A `Withdraw` of every lamport would remove the account as `Close` does,
/// in its creation slot too: `Withdraw` leaves it its rent, in any slot.
#[test]
fn withdraw_takes_only_what_is_above_rent() {
    let world = World::new();
    let lamports = world.accounts[0].1.lamports;
    let rent = at(0)
        .sysvars
        .rent
        .minimum_balance(world.accounts[0].1.data.len());
    for (lamports, check) in [
        (lamports, Check::err(ProgramError::InsufficientFunds)),
        // One lamport into its rent.
        (
            lamports - rent + 1,
            Check::err(ProgramError::InsufficientFunds),
        ),
        (lamports - rent, Check::success()),
    ] {
        let withdraw = create_withdraw_instruction(&world.accounts[0].0, &world.receiver, lamports);
        let transaction = world.signed(&[world.passthrough(withdraw)]);
        // Slot 0 is the slot the account was created in.
        process_transaction(&at(0), &transaction, &world.accounts, &[check]);
    }
}

#[test]
fn a_signature_is_good_through_its_valid_until_slot() {
    let world = World::new();
    let options = Options {
        after: &[world.close()],
        valid_until: Some(5),
        ..Options::default()
    };
    let transaction = world.signed_by(ed25519(&world.key), &options);

    process_transaction(&at(5), &transaction, &world.accounts, &[Check::success()]);
    process_transaction(
        &at(6),
        &transaction,
        &world.accounts,
        &[Check::err(VectorError::Expired.into())],
    );

    // No one else can extend it: the digest covers `valid_until`.
    let mut extended = transaction.clone();
    extended[1].data[1..9].copy_from_slice(&100u64.to_le_bytes());
    process_transaction(
        &at(6),
        &extended,
        &world.accounts,
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );
}

/// A signer with no `Verify` before its `Advance`: the `Advance` is the
/// transaction's first instruction, or what comes before it is something
/// else.
#[test]
fn advance_refuses_a_signer_with_no_verify_before_it() {
    let world = World::new();
    let (system, system_account) = keyed_account_for_system_program();
    let mut accounts = world.accounts.clone();
    accounts.push((system, system_account));

    let [_, advance] = world.signed(&[]).try_into().unwrap();
    assert_eq!(
        world.run(&[advance], &accounts),
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );

    let before = transfer(&world.receiver, &world.receiver, 0);
    let options = Options {
        before: &[before],
        ..Options::default()
    };
    let signed = world.signed_by(ed25519(&world.key), &options);
    let [before, _, advance] = signed.try_into().unwrap();
    assert_eq!(
        world.run(&[before, advance], &accounts),
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
}

/// A verifier called with the account alone answers `Expand`, and succeeds
/// without checking a signature. It names no digest, so it is no `Verify`.
#[test]
fn advance_refuses_an_expand_where_its_verify_should_be() {
    let world = World::new();
    let [mut expand, advance] = world.signed(&[]).try_into().unwrap();
    expand.accounts.truncate(1);
    expand.data.clear();
    assert!(matches!(
        world.run(&[expand, advance], &world.accounts),
        TransactionProgramResult::Failure(1, _)
    ));
}

/// An instruction put between the `Verify` and the `Advance`: the `Advance`
/// then finds it where its `Verify` should be.
#[test]
fn advance_refuses_an_instruction_between_its_verify_and_it() {
    let world = World::new();
    let (system, system_account) = keyed_account_for_system_program();
    let mut accounts = world.accounts.clone();
    accounts.push((system, system_account));

    let [verify, advance] = world.signed(&[]).try_into().unwrap();
    let between = transfer(&world.receiver, &world.receiver, 0);
    assert_eq!(
        world.run(&[verify, between, advance], &accounts),
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
}

/// The account names its verifier. A `Verify` that passes in another
/// program, here the Ed25519 verifier for an account that names the
/// secp256k1 one, is not its verifier's word.
#[test]
fn advance_refuses_a_verify_by_another_program_than_the_accounts_verifier() {
    let world = World::new();
    // An account that stores an Ed25519 key, and names another verifier.
    let other = SECP256K1;
    let signer = VectorSigner::new(other, &world.identity, 64, |digest| {
        ed25519(&world.key).sign(digest)
    });
    let vector = signer.address();
    let accounts = [(
        vector,
        build_vector_account(
            NONCE,
            &other,
            &world.identity,
            10_000_000_000,
            &world.identity,
        ),
    )];
    let mut transaction = world.signed_by(signer, &Options::default());

    // By its own verifier, which cannot read the key.
    assert!(matches!(
        world.run(&transaction, &accounts),
        TransactionProgramResult::Failure(0, _)
    ));
    // By the Ed25519 verifier, which says yes: the key did sign.
    transaction[0].program_id = ED25519;
    assert_eq!(
        world.run(&transaction, &accounts),
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
}

/// A `Verify` on another account of the same key passes: the key did sign
/// this digest. It says nothing about the account the `Advance` lists.
#[test]
fn advance_refuses_a_verify_about_another_account() {
    let world = World::new();
    // Another account that stores the same key.
    let other = SECP256K1;
    let (twin, _) = find_vector_pda(&other, &world.identity);
    let mut accounts = world.accounts.clone();
    accounts.push((
        twin,
        build_vector_account(
            NONCE,
            &other,
            &world.identity,
            10_000_000_000,
            &world.identity,
        ),
    ));

    let mut transaction = world.signed(&[]);
    transaction[0].accounts[0].pubkey = twin;
    assert_eq!(
        world.run(&transaction, &accounts),
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
}

/// The digest is of the transaction as it was signed: its instructions, in
/// their order, and where the `Advance` is among them.
#[test]
fn advance_refuses_another_order_of_the_instructions_than_was_signed() {
    let world = World::new();
    let (system, system_account) = keyed_account_for_system_program();
    let mut accounts = world.accounts.clone();
    accounts.push((system, system_account));
    let failure =
        |index| TransactionProgramResult::Failure(index, ProgramError::MissingRequiredSignature);

    let one = transfer(&world.receiver, &world.receiver, 1);
    let two = transfer(&world.receiver, &world.receiver, 2);
    let signed = world.signed(&[one, two]);
    assert_eq!(
        world.run(&signed, &accounts),
        TransactionProgramResult::Success
    );
    let [verify, advance, one, two] = signed.try_into().unwrap();

    // The two after it, swapped.
    let swapped = [verify.clone(), advance.clone(), two.clone(), one.clone()];
    assert_eq!(world.run(&swapped, &accounts), failure(1));
    // One of them moved before it.
    let moved = [one.clone(), verify.clone(), advance.clone(), two.clone()];
    assert_eq!(world.run(&moved, &accounts), failure(2));
    // One of them left out, or run twice.
    let without = [verify.clone(), advance.clone(), one.clone()];
    assert_eq!(world.run(&without, &accounts), failure(1));
    let twice = [verify, advance, one.clone(), one, two];
    assert_eq!(world.run(&twice, &accounts), failure(1));
}

/// The nonce moves to the digest, so a transaction lands once: afterwards
/// its `Verify` still passes, and the `Advance` makes another digest, of
/// the nonce the account holds now.
#[test]
fn advance_refuses_a_transaction_replayed_after_the_nonce_moved() {
    let world = World::new();
    let transaction = world.signed(&[]);
    let landed = process_transaction(&at(1), &transaction, &world.accounts, &[Check::success()]);
    assert_eq!(
        world.run(&transaction, &landed.resulting_accounts),
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
}

/// `Advance` data is `valid_until` and nothing else: there is nothing in it
/// that no one signed.
#[test]
fn advance_refuses_data_that_is_not_eight_bytes() {
    let world = World::new();
    let transaction = world.signed(&[]);
    for extra in [true, false] {
        let mut changed = transaction.clone();
        if extra {
            changed[1].data.push(0);
        } else {
            changed[1].data.pop();
        }
        assert_eq!(
            world.run(&changed, &world.accounts),
            TransactionProgramResult::Failure(1, ProgramError::InvalidInstructionData)
        );
    }
}

/// A `Verify` starts by saying whether a next key follows, 0 or 1. Anything
/// else is no `Verify`.
#[test]
fn verify_refuses_an_unknown_next_key_tag() {
    let world = World::new();
    let mut transaction = world.signed(&[]);
    assert_eq!(transaction[0].data[0], 0);
    transaction[0].data[0] = 2;
    assert_eq!(
        world.run(&transaction, &world.accounts),
        TransactionProgramResult::Failure(0, ProgramError::InvalidInstructionData)
    );
}

/// A verifier that takes any signature: what `Advance` refuses through it,
/// it refuses whatever the verifier.
const ANY_SIGNATURE: Address = Address::new_from_array([0xaa; 32]);

solana_program_runtime::declare_process_instruction!(AnySignature, 1, |_invoke_context| { Ok(()) });

/// The digest covers every byte of a `Verify` but its own address and the
/// signature. So another signature of the same length is the same approval,
/// and a longer one, or another account, is refused: here through a verifier
/// that takes any signature, so that nothing but `Advance` refuses them.
#[test]
fn the_digest_covers_a_verify_but_its_address_and_the_signature() {
    use mollusk_svm::program::{create_keyed_account_for_builtin_program, Builtin};
    use solana_instruction::AccountMeta;
    use solana_program_runtime::solana_sbpf::program::BuiltinFunctionDefinition;

    let mut mollusk = at(1);
    mollusk.program_cache.add_builtin(Builtin {
        program_id: ANY_SIGNATURE,
        name: "any_signature",
        register_fn: AnySignature::register,
    });
    let identity = [5; 32];
    let mut signer = VectorSigner::new(ANY_SIGNATURE, &identity, 8, |_| Ok(vec![1; 8]));
    let vector = signer.address();
    let accounts = [
        (
            vector,
            build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity),
        ),
        (
            ANY_SIGNATURE,
            create_keyed_account_for_builtin_program(&ANY_SIGNATURE, "any_signature").1,
        ),
    ];
    let signed = execute(
        &mut [signer.at(NONCE)],
        &Address::new_unique(),
        &[],
        &Options::default(),
    )
    .unwrap()
    .instructions;
    let run = |change: fn(&mut Instruction)| {
        let mut transaction = signed.clone();
        change(&mut transaction[0]);
        let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
        (result.program_result, result.resulting_accounts == accounts)
    };

    let refused = (
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature),
        true,
    );
    assert_eq!(run(|_| {}).0, TransactionProgramResult::Success);
    assert_eq!(
        run(|verify| verify.data[1..].fill(2)).0,
        TransactionProgramResult::Success
    );
    assert_eq!(run(|verify| verify.data.push(1)), refused);
    assert_eq!(
        run(|verify| verify
            .accounts
            .push(AccountMeta::new_readonly(ANY_SIGNATURE, false))),
        refused
    );
}
