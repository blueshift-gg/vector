//! `Advance` takes only the `Verify`s that are about this account, this
//! verifier and this transaction. It checks no signature itself, so each test
//! here is a way to have it take another.

use crate::keys::Owner;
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
    VectorAccount, VectorError,
};
use vector_testing::{outer_signer, AnyKey};

use crate::common::{
    at, build_vector_account, passthrough, process_transaction, with_state_len, NONCE,
};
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
        let vector = ed25519(&key).account.address();
        let receiver = outer_signer();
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
        passthrough(&mut [ed25519(&self.key).at(NONCE)], &[instruction])
    }

    fn close(&self) -> Instruction {
        self.passthrough(create_close_instruction(
            &self.accounts[0].0,
            &self.receiver,
        ))
    }

    /// The instructions before, `[Verify, Advance]` and those after, signed
    /// by `signer` over `NONCE`.
    fn signed_by(&self, mut signer: Owner, options: &Options) -> Vec<Instruction> {
        let payer = outer_signer();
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
    let signer = Owner::new(AnyKey::new(ED25519, &world.identity, 64), |digest| {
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
    let signer = Owner::new(AnyKey::new(other, &world.identity, 64), |digest| {
        ed25519(&world.key).sign(digest)
    });
    let vector = signer.account.address();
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
    // By the Ed25519 verifier, which refuses an account that names another.
    transaction[0].program_id = ED25519;
    assert_eq!(
        world.run(&transaction, &accounts),
        TransactionProgramResult::Failure(0, ProgramError::InvalidAccountData)
    );

    // By a verifier that says yes to anything, signed as it: the `Advance`
    // refuses it.
    let (mollusk, any_signature) = any_signature();
    let mut signer = Owner::new(AnyKey::new(ANY_SIGNATURE, &world.identity, 64), |_| {
        Ok(vec![0; 64])
    });
    signer.account = vector_signer::Account::from_address(vector, signer.account.key().clone());
    let transaction = world.signed_by(signer, &Options::default());
    let result = process_transaction(
        &mollusk,
        &transaction,
        &[accounts[0].clone(), any_signature],
        &[],
    );
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
}

/// A `Verify` on another account of the same key, which names another
/// verifier: the verifier refuses it. Whatever it said, it is about another
/// account than the one the `Advance` lists.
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
        TransactionProgramResult::Failure(0, ProgramError::InvalidAccountData)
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

/// `Advance` data is `valid_until`, and nothing else: there is nothing in it
/// that no one signed.
#[test]
fn advance_refuses_data_it_does_not_read() {
    let world = World::new();
    let transaction = world.signed(&[]);
    for change in [(|data| data.push(0)) as fn(&mut Vec<u8>), |data| {
        data.truncate(8)
    }] {
        let mut changed = transaction.clone();
        change(&mut changed[1].data);
        assert_eq!(
            world.run(&changed, &world.accounts),
            TransactionProgramResult::Failure(1, ProgramError::InvalidInstructionData)
        );
    }
}

/// A verifier that takes any signature: what `Advance` refuses through it,
/// it refuses whatever the verifier.
const ANY_SIGNATURE: Address = Address::new_from_array([0xaa; 32]);

solana_program_runtime::declare_process_instruction!(AnySignature, 1, |_invoke_context| { Ok(()) });

/// A Mollusk with `ANY_SIGNATURE`, and its account.
fn any_signature() -> (mollusk_svm::Mollusk, (Address, Account)) {
    use mollusk_svm::program::{create_keyed_account_for_builtin_program, Builtin};
    use solana_program_runtime::solana_sbpf::program::BuiltinFunctionDefinition;

    let mut mollusk = at(1);
    mollusk.program_cache.add_builtin(Builtin {
        program_id: ANY_SIGNATURE,
        name: "any_signature",
        register_fn: AnySignature::register,
    });
    let account = create_keyed_account_for_builtin_program(&ANY_SIGNATURE, "any_signature").1;
    (mollusk, (ANY_SIGNATURE, account))
}

/// `Advance` writes a signer's update over the start of its identity, and
/// refuses one longer than the account's `state_len`: the rest of the
/// identity (a recovery key, say) never changes, and an account of a key
/// that never changes takes no update at all. Here through a verifier that
/// takes any signature and update, which is what would let one through.
#[test]
fn advance_writes_an_update_of_at_most_state_len() {
    let (mollusk, any_signature) = any_signature();
    let identity = [5; 8];
    // `signed` is the `state_len` the key signs with, `state_len` the
    // account's.
    let run_signed = |signed: u16, state_len: u16, update: &[u8]| {
        let key = AnyKey {
            state_len: signed,
            ..AnyKey::new(ANY_SIGNATURE, &identity, 8)
        };
        let mut signer = Owner::new(key, |_| Ok(vec![1; 8]));
        signer.update = update.to_vec();
        let vector = signer.account.address();
        let account = with_state_len(
            build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity),
            state_len,
        );
        let transaction = execute(
            &mut [signer.at(NONCE)],
            &outer_signer(),
            &[],
            &Options::default(),
        )
        .unwrap()
        .instructions;
        let accounts = [(vector, account), any_signature.clone()];
        let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
        let stored = result.resulting_accounts[0].1.data[VectorAccount::HEADER_LEN..].to_vec();
        (result.program_result, stored)
    };
    let run = |state_len: u16, update: &[u8]| run_signed(state_len, state_len, update);

    let landed = TransactionProgramResult::Success;
    let refused = TransactionProgramResult::Failure(1, ProgramError::InvalidInstructionData);
    assert_eq!(run(4, &[7; 4]), (landed.clone(), [[7; 4], [5; 4]].concat()));
    assert_eq!(
        run(4, &[7; 2]),
        (landed.clone(), [&[7; 2][..], &[5; 6]].concat())
    );
    assert_eq!(run(4, &[]), (landed, identity.to_vec()));
    // Its SDK refuses an update over the key's `state_len`, and `Advance`
    // one over the account's.
    assert_eq!(run_signed(5, 4, &[7; 5]).0, refused);
    // A Verify with an update, for an account that takes none: `Advance`
    // reads all its data as the signature, so the digest is another.
    assert_eq!(
        run_signed(4, 0, &[7]),
        (
            TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature),
            identity.to_vec()
        )
    );
}

/// A key that never changes signs a `Verify` whose data is the signature
/// alone, as before there were updates: its account's `state_len` of 0 is
/// what says there is none. Its SDK refuses an update for it.
#[test]
fn a_stateless_verify_is_the_signature_alone() {
    let (mollusk, any_signature) = any_signature();
    let identity = [5; 8];
    let mut signer = Owner::new(AnyKey::new(ANY_SIGNATURE, &identity, 8), |_| Ok(vec![1; 8]));
    let vector = signer.account.address();
    let account = build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity);
    let transaction = execute(
        &mut [signer.at(NONCE)],
        &outer_signer(),
        &[],
        &Options::default(),
    )
    .unwrap()
    .instructions;
    assert_eq!(transaction[0].data, vec![1; 8]);
    let accounts = [(vector, account), any_signature];
    let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
    assert_eq!(result.program_result, TransactionProgramResult::Success);

    signer.update = vec![7];
    assert!(execute(
        &mut [signer.at(NONCE)],
        &outer_signer(),
        &[],
        &Options::default(),
    )
    .is_err());
}

/// The digest covers every byte of a `Verify` but its own address and the
/// signature. So another signature of the same length is the same approval,
/// and a longer one is refused. So is another update, an account added, or
/// the digest made writable. Here
/// through a verifier that takes any signature, so that nothing but `Advance`
/// refuses them.
#[test]
fn the_digest_covers_a_verify_but_its_address_and_the_signature() {
    use solana_instruction::AccountMeta;

    let (mollusk, any_signature) = any_signature();
    let identity = [5; 32];
    let key = AnyKey {
        state_len: 1,
        ..AnyKey::new(ANY_SIGNATURE, &identity, 8)
    };
    let mut signer = Owner::new(key, |_| Ok(vec![1; 8]));
    signer.update = vec![7];
    let vector = signer.account.address();
    let account = build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity);
    let accounts = [(vector, with_state_len(account, 1)), any_signature];
    let signed = execute(
        &mut [signer.at(NONCE)],
        &outer_signer(),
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
        run(|verify| verify.data[6..].fill(2)).0,
        TransactionProgramResult::Success
    );
    assert_eq!(run(|verify| verify.data.push(1)), refused);
    // The update's byte: its count, offset and length come before it.
    assert_eq!(run(|verify| verify.data[5] = 8), refused);
    assert_eq!(
        run(|verify| verify
            .accounts
            .push(AccountMeta::new_readonly(ANY_SIGNATURE, false))),
        refused
    );
    assert_eq!(run(|verify| verify.accounts[1].is_writable = true), refused);
}

/// The runtime makes each program the transaction runs read-only in the
/// instructions sysvar, whatever an instruction asks, unless the upgradeable
/// loader is in it. A key that signed over a writable flag on one signed a
/// sysvar the transaction never has, and is refused; over the flag the
/// sysvar has, it lands, writable asked or not. Its SDK refuses to build
/// the first. Here through a verifier that takes any signature, which a call
/// after the `Advance` names as writable.
#[test]
fn advance_refuses_a_digest_over_a_program_the_runtime_makes_read_only() {
    use solana_instruction::AccountMeta;

    let (mollusk, any_signature) = any_signature();
    let identity = [5; 8];
    let mut signer = Owner::new(AnyKey::new(ANY_SIGNATURE, &identity, 8), |_| Ok(vec![1; 8]));
    let vector = signer.account.address();
    let account = build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity);
    let accounts = [(vector, account), any_signature];
    let after = [Instruction {
        program_id: ANY_SIGNATURE,
        accounts: vec![AccountMeta::new_readonly(ANY_SIGNATURE, false)],
        data: vec![],
    }];
    let options = Options {
        after: &after,
        ..Options::default()
    };
    let mut transaction = execute(&mut [signer.at(NONCE)], &outer_signer(), &[], &options)
        .unwrap()
        .instructions;
    assert_eq!(
        transaction[0].accounts[1].pubkey,
        digest(&transaction).into()
    );
    let run = |transaction: &[Instruction]| {
        let result = process_transaction(&mollusk, transaction, &accounts, &[]);
        (result.program_result, result.resulting_accounts == accounts)
    };

    transaction[2].accounts[0].is_writable = true;
    assert_eq!(run(&transaction).0, TransactionProgramResult::Success);
    transaction[0].accounts[1].pubkey = digest(&transaction).into();
    assert_eq!(
        run(&transaction),
        (
            TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature),
            true
        )
    );
}

/// The digest a key signs over `transaction`, `[Verify, Advance, ...]` at
/// [`NONCE`], with each account flagged as its instructions ask: what the SDK
/// hashes, before the runtime has made any account read-only.
fn digest(transaction: &[Instruction]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    use solana_instruction::{BorrowedAccountMeta, BorrowedInstruction};
    use std::collections::HashMap;

    let mut flags = HashMap::from([(outer_signer(), (true, true))]);
    for meta in transaction.iter().flat_map(|ix| &ix.accounts) {
        let (is_signer, is_writable) = flags.entry(meta.pubkey).or_default();
        *is_signer |= meta.is_signer;
        *is_writable |= meta.is_writable;
    }
    let borrowed: Vec<BorrowedInstruction> = (transaction.iter())
        .map(|ix| BorrowedInstruction {
            program_id: &ix.program_id,
            accounts: (ix.accounts.iter())
                .map(|meta| BorrowedAccountMeta {
                    pubkey: &meta.pubkey,
                    is_signer: flags[&meta.pubkey].0,
                    is_writable: flags[&meta.pubkey].1,
                })
                .collect(),
            data: &ix.data,
        })
        .collect();
    let mut sysvar = solana_instructions_sysvar::construct_instructions_data(&borrowed);
    let len = sysvar.len();
    sysvar[len - 2..].copy_from_slice(&1u16.to_le_bytes());
    let mut parts = [&[][..]; 4];
    vector_interface::digest_parts(&sysvar, 0..1, &[0], &mut parts).unwrap();
    let hash = parts
        .iter()
        .fold(Sha256::new(), |hash, part| hash.chain_update(part));
    let hashed: [u8; 32] = hash.finalize().into();
    Sha256::new()
        .chain_update(hashed)
        .chain_update(NONCE)
        .finalize()
        .into()
}

/// A verifier reads a `Verify`'s vector account and digest, and takes any
/// accounts after them: a verifier may read more, and the digest covers them
/// (see `the_digest_covers_accounts_after_the_digest` in `vector_interface`).
/// Here the Ed25519 verifier alone, over a digest its key signed: with one
/// account after the digest, or three, it checks the same signature.
#[test]
fn a_verifier_takes_accounts_after_the_digest() {
    use solana_instruction::AccountMeta;

    let key = SigningKey::from_bytes(&[3; 32]);
    let identity = ed25519_pubkey(&key);
    let (vector, _) = find_vector_pda(&ED25519, &identity);
    let account = build_vector_account(NONCE, &ED25519, &identity, 10_000_000, &identity);
    let digest = [7; 32];
    let signature = key.sign(&vector_signer::signed(&digest)).to_bytes();
    let verify = |more: usize, signature: &[u8]| Instruction {
        program_id: ED25519,
        accounts: [
            vec![
                AccountMeta::new_readonly(vector, false),
                AccountMeta::new_readonly(digest.into(), false),
            ],
            (0..more)
                .map(|_| AccountMeta::new_readonly(Address::new_unique(), false))
                .collect(),
        ]
        .concat(),
        data: signature.to_vec(),
    };
    let accounts = [(vector, account)];
    let run = |instruction: Instruction| {
        process_transaction(&at(1), &[instruction], &accounts, &[]).program_result
    };

    for more in [0, 1, 3] {
        assert_eq!(
            run(verify(more, &signature)),
            TransactionProgramResult::Success,
            "{more} more"
        );
        let mut other = signature;
        other[0] ^= 1;
        assert_eq!(
            run(verify(more, &other)),
            TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature),
            "{more} more"
        );
    }
}

/// An account holding a commitment to the key `Migrate` named has no nonce
/// until that key's `Initialize` lands, so `Advance` refuses it, even behind
/// a `Verify` that passes: here through a verifier that takes any signature.
#[test]
fn advance_refuses_an_account_holding_a_commitment() {
    let (mollusk, any_signature) = any_signature();
    let identity = [5; 32];
    let mut signer = Owner::new(AnyKey::new(ANY_SIGNATURE, &identity, 8), |_| Ok(vec![1; 8]));
    let vector = signer.account.address();
    let account = build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity);
    let transaction = execute(
        &mut [signer.at(NONCE)],
        &outer_signer(),
        &[],
        &Options::default(),
    )
    .unwrap()
    .instructions;
    let landed = process_transaction(
        &mollusk,
        &transaction,
        &[(vector, account.clone()), any_signature.clone()],
        &[],
    );
    assert_eq!(landed.program_result, TransactionProgramResult::Success);

    // As `Migrate` leaves it: no nonce, and a commitment.
    let mut committed = account;
    committed.data[..32].fill(0);
    let (header, _) = VectorAccount::load_mut_unchecked(&mut committed.data).unwrap();
    header.set_commitment(true);
    let accounts = [(vector, committed), any_signature];
    let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::InvalidAccountData)
    );
    assert_eq!(result.resulting_accounts, accounts);
}

/// A key whose `Verify` carries the updates it is given, through
/// `ANY_SIGNATURE`, which takes any signature.
#[derive(Clone)]
struct Updating {
    identity: Vec<u8>,
    state_len: u16,
}

impl vector_signer::Key for Updating {
    type Update = Vec<(u16, Vec<u8>)>;

    fn verifier(&self) -> Address {
        ANY_SIGNATURE
    }
    fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }
    fn state_len(&self) -> u16 {
        self.state_len
    }
    fn update(&self, _: &Self::Update) -> Result<Vec<u8>, vector_signer::SignError> {
        Ok(vec![])
    }
    fn updates(
        &self,
        updates: &Self::Update,
        _: &[u8],
    ) -> Result<Vec<(u16, Vec<u8>)>, vector_signer::SignError> {
        Ok(updates.clone())
    }
    fn signature_len(&self) -> usize {
        8
    }
    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        digest.to_vec()
    }
}

/// A `Verify` of a key with a state carries any number of updates, each an
/// offset in the state and bytes, and `Advance` writes each over the state.
/// Each is within the state, in order, and none over another: its SDK
/// refuses another before anything signs, and `Advance` one past the
/// account's state.
#[test]
fn advance_writes_each_update_within_the_state() {
    let (mollusk, any_signature) = any_signature();
    let identity = [5; 12];
    // `signed` is the `state_len` the key signs with, `state_len` the
    // account's.
    let run = |signed: u16, state_len: u16, updates: Vec<(u16, Vec<u8>)>| {
        let key = Updating {
            identity: identity.to_vec(),
            state_len: signed,
        };
        let account = vector_signer::Account::new(key);
        let vector = account.address();
        let stored = with_state_len(
            build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity),
            state_len,
        );
        let transaction = execute(
            &mut [account.at(NONCE, updates).sign_with(|_| Ok(vec![1; 8]))],
            &outer_signer(),
            &[],
            &Options::default(),
        )?
        .instructions;
        let accounts = [(vector, stored), any_signature.clone()];
        let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
        let stored = result.resulting_accounts[0].1.data[VectorAccount::HEADER_LEN..].to_vec();
        Ok::<_, vector_signer::SignError>((result.program_result, stored))
    };
    let landed = TransactionProgramResult::Success;

    // Two updates: two bytes at 0, one at 5. The rest of the identity stays.
    let (result, stored) = run(8, 8, vec![(0, vec![7, 7]), (5, vec![9])]).unwrap();
    assert_eq!(result, landed);
    assert_eq!(stored, [7, 7, 5, 5, 5, 9, 5, 5, 5, 5, 5, 5]);
    // None, and one to the very end of the state.
    assert_eq!(
        run(8, 8, vec![]).unwrap(),
        (landed.clone(), identity.to_vec())
    );
    let (result, stored) = run(8, 8, vec![(6, vec![7, 7])]).unwrap();
    assert_eq!(result, landed);
    assert_eq!(stored, [5, 5, 5, 5, 5, 5, 7, 7, 5, 5, 5, 5]);

    // Past the state, over each other, or out of order: refused before
    // anything signs.
    assert!(run(8, 8, vec![(7, vec![7, 7])]).is_err());
    assert!(run(8, 8, vec![(0, vec![7, 7]), (1, vec![9])]).is_err());
    assert!(run(8, 8, vec![(5, vec![9]), (0, vec![7])]).is_err());

    // Within the key's state but past the account's: `Advance` refuses it,
    // and the identity stays.
    assert_eq!(
        run(8, 4, vec![(5, vec![9])]).unwrap(),
        (
            TransactionProgramResult::Failure(1, ProgramError::InvalidInstructionData),
            identity.to_vec()
        )
    );
}

/// A signed `Verify` of two updates, then each part of them changed after the
/// signature: the number of updates, an offset, a length, a byte, their
/// order. `Advance` refuses each and the account stays: one that still reads
/// as updates within the state is another digest, and one that does not is
/// no `Verify`. Here through a verifier that takes any signature, so that
/// nothing but `Advance` refuses them.
#[test]
fn advance_refuses_every_change_to_signed_updates() {
    let (mollusk, any_signature) = any_signature();
    let identity = [5; 12];
    let key = Updating {
        identity: identity.to_vec(),
        state_len: 8,
    };
    let account = vector_signer::Account::new(key);
    let vector = account.address();
    let stored = with_state_len(
        build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity),
        8,
    );
    let signed = execute(
        &mut [account
            .at(NONCE, vec![(0, vec![7, 7]), (5, vec![9])])
            .sign_with(|_| Ok(vec![1; 8]))],
        &outer_signer(),
        &[],
        &Options::default(),
    )
    .unwrap()
    .instructions;
    // Two updates, 2 bytes at 0 and 1 at 5, then the signature.
    assert_eq!(
        signed[0].data,
        [&[2, 0, 0, 2, 0, 7, 7, 5, 0, 1, 0, 9][..], &[1; 8]].concat()
    );
    let accounts = [(vector, stored), any_signature];
    let run = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut transaction = signed.clone();
        change(&mut transaction[0].data);
        let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
        assert_eq!(result.resulting_accounts, accounts);
        result.program_result
    };
    let resigned = TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature);
    let malformed = TransactionProgramResult::Failure(1, ProgramError::InvalidInstructionData);

    // Unchanged, it lands.
    assert_eq!(
        process_transaction(&mollusk, &signed, &accounts, &[]).program_result,
        TransactionProgramResult::Success
    );
    for (name, change, refused) in [
        // Read as fewer updates, the rest as the signature.
        (
            "one update",
            &(|d: &mut Vec<u8>| d[0] = 1) as &dyn Fn(&mut Vec<u8>),
            &resigned,
        ),
        ("no update", &|d: &mut Vec<u8>| d[0] = 0, &resigned),
        // A third update read out of the signature reaches past the state.
        ("three updates", &|d: &mut Vec<u8>| d[0] = 3, &malformed),
        // Moved within the state, to its end, or past it.
        ("first at 1", &|d: &mut Vec<u8>| d[1] = 1, &resigned),
        ("second at 6", &|d: &mut Vec<u8>| d[7] = 6, &resigned),
        ("second at 7", &|d: &mut Vec<u8>| d[7] = 7, &resigned),
        ("second at 8", &|d: &mut Vec<u8>| d[7] = 8, &malformed),
        ("second at 256 + 5", &|d: &mut Vec<u8>| d[8] = 1, &malformed),
        // Over the first.
        ("second at 1", &|d: &mut Vec<u8>| d[7] = 1, &malformed),
        // Lengths: shorter, so the next reads from the update's bytes; longer,
        // into the signature, or past the state.
        ("first of 1", &|d: &mut Vec<u8>| d[3] = 1, &malformed),
        ("second of 2", &|d: &mut Vec<u8>| d[9] = 2, &resigned),
        ("second of 4", &|d: &mut Vec<u8>| d[9] = 4, &malformed),
        (
            "second of 256 + 1",
            &|d: &mut Vec<u8>| d[10] = 1,
            &malformed,
        ),
        // The bytes it writes.
        ("first byte", &|d: &mut Vec<u8>| d[5] = 8, &resigned),
        ("second byte", &|d: &mut Vec<u8>| d[11] = 8, &resigned),
        // Their order.
        (
            "swapped",
            &|d: &mut Vec<u8>| {
                let swapped = [&d[7..12], &d[1..7]].concat();
                d[1..12].copy_from_slice(&swapped);
            },
            &malformed,
        ),
        // One more, past the state, in place of the signature's first bytes.
        (
            "a third, past the state",
            &|d: &mut Vec<u8>| {
                d[0] = 3;
                d[12..17].copy_from_slice(&[9, 0, 1, 0, 9]);
            },
            &malformed,
        ),
        // One more within the state: another digest.
        (
            "a third, within the state",
            &|d: &mut Vec<u8>| {
                d[0] = 3;
                d[12..17].copy_from_slice(&[7, 0, 1, 0, 9]);
            },
            &resigned,
        ),
    ] {
        assert_eq!(run(change), *refused, "{name}");
    }
}

/// Updates the key signs within its own state but past the account's: across
/// its end, at it, past the identity, at the edge of a u16. `Advance` refuses
/// each, and no byte of the account changes: past `state_len`, the identity
/// (a recovery key, say) only `Migrate` changes. Within the state, only the
/// state changes. An account whose `state_len` is past its identity, which
/// its verifier would refuse, takes none.
#[test]
fn no_update_writes_past_the_accounts_state() {
    let (mollusk, any_signature) = any_signature();
    let identity: Vec<u8> = (0..12).collect();
    let run = |state_len: u16, updates: Vec<(u16, Vec<u8>)>| {
        let key = Updating {
            identity: identity.clone(),
            state_len: u16::MAX,
        };
        let account = vector_signer::Account::new(key);
        let vector = account.address();
        let stored = with_state_len(
            build_vector_account(NONCE, &ANY_SIGNATURE, &identity, 10_000_000, &identity),
            state_len,
        );
        let transaction = execute(
            &mut [account.at(NONCE, updates).sign_with(|_| Ok(vec![1; 8]))],
            &outer_signer(),
            &[],
            &Options::default(),
        )
        .unwrap()
        .instructions;
        let accounts = [(vector, stored), any_signature.clone()];
        let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
        let after = result.resulting_accounts[0].1.data.clone();
        let before = accounts[0].1.data.clone();
        (result.program_result, before, after)
    };
    let header = VectorAccount::HEADER_LEN;

    for updates in [
        vec![(3, vec![9, 9])],
        vec![(4, vec![9])],
        vec![(0, vec![9; 4]), (4, vec![9])],
        vec![(11, vec![9])],
        vec![(12, vec![9])],
        vec![(100, vec![9])],
        vec![(u16::MAX, vec![])],
        vec![(u16::MAX - 1, vec![9])],
        vec![(0, vec![9; 5])],
    ] {
        let (result, before, after) = run(4, updates.clone());
        assert_eq!(
            result,
            TransactionProgramResult::Failure(1, ProgramError::InvalidInstructionData),
            "{updates:?}"
        );
        assert_eq!(after, before, "{updates:?}");
    }

    // Within the state: its 4 bytes change, the identity after them and the
    // header but the nonce do not.
    let (result, before, after) = run(4, vec![(0, vec![9, 9]), (2, vec![8, 8])]);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(after[header..header + 4], [9, 9, 8, 8]);
    assert_eq!(after[header + 4..], before[header + 4..]);
    assert_eq!(after[32..header], before[32..header]);
    // Nothing at its very end.
    let (result, _, after) = run(4, vec![(4, vec![])]);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(after[header..], identity[..]);

    // A `state_len` past the identity: an update past the identity is no
    // byte of the account's, and `Advance` takes none.
    let (result, before, after) = run(20, vec![(14, vec![9])]);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(1, ProgramError::InvalidAccountData)
    );
    assert_eq!(after, before);
}
