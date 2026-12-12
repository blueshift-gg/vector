//! What the 2.0 review closed: a signature is only ever over `"vector:" ||
//! message`; a nonce account is not a vector account; a vector does not close
//! in its creation slot; a transaction expires at its `valid_until`; and
//! EIP-191 takes a wallet's `v`.
//!
//! And what holds an `Advance` to its `Verify`s: the program checks no
//! signature, so each test here is a way to have it take a `Verify` that
//! was not about this account, this verifier or this transaction.

use ed25519_dalek::{Signer, SigningKey, Verifier};
use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check},
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use solana_system_interface::instruction::transfer;
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_close_subinstruction,
    create_initialize_instruction, create_initialize_nonce_instruction,
    create_passthrough_instruction, create_withdraw_subinstruction, find_vector_pda,
    sign_advance_instructions, signed, AdvanceSigner, NonceAccount, PassthroughSigner,
    VectorAccount, VectorError, ID as PROGRAM_ID,
};

use crate::common::{
    at, build_vector_account, mollusk, process_transaction, sign_ed25519_advance, NONCE, RENT,
};
use crate::keys::{
    ed25519_pubkey, eip191_eth_address, sign_message_eip191, ED25519, EIP191, SECP256K1,
};

fn nonce_account(vector: &Address, created: u64) -> Account {
    Account {
        lamports: RENT,
        data: [&[0x11; 32][..], vector.as_ref(), &created.to_le_bytes()].concat(),
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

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
        let (vector, _) = find_vector_pda(&ED25519, &identity);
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

    fn close(&self) -> Instruction {
        create_passthrough_instruction(
            &[PassthroughSigner::vector(&ED25519, &self.identity)],
            &[create_close_subinstruction(
                &ED25519,
                &self.identity,
                &self.receiver,
            )],
        )
    }

    /// `[Verify, Advance]` and `post`, signed over the vector's own nonce,
    /// by `sign_over`, which turns what the key signs into a signature.
    fn advance(
        &self,
        valid_until: u64,
        post: &[Instruction],
        sign_over: impl Fn(&[u8; 32]) -> [u8; 64],
    ) -> Vec<Instruction> {
        self.advance_after(&[], valid_until, post, sign_over)
    }

    /// [`Self::advance`], after `pre`.
    fn advance_after(
        &self,
        pre: &[Instruction],
        valid_until: u64,
        post: &[Instruction],
        sign_over: impl Fn(&[u8; 32]) -> [u8; 64],
    ) -> Vec<Instruction> {
        let signer = AdvanceSigner::new(&ED25519, &self.identity);
        let message = advance_message(&[(signer, NONCE)], pre, post, None, Some(valid_until));
        let signature = sign_over(&message);
        let advance =
            create_advance_instructions(&message, &[(signer, &signature[..])], Some(valid_until));
        [pre.to_vec(), advance, post.to_vec()].concat()
    }

    /// A signed advance with nothing around it: `[Verify, Advance]`.
    fn signed_advance(&self) -> Vec<Instruction> {
        self.advance(u64::MAX, &[], |d| self.signs(d))
    }

    /// Run `transaction` over `accounts` in slot 1. A failure changes
    /// nothing.
    fn run(
        &self,
        transaction: &[Instruction],
        accounts: &[(Address, Account)],
    ) -> TransactionProgramResult {
        let result = process_transaction(
            &at(1),
            &transaction.iter().collect::<Vec<_>>(),
            accounts,
            &[],
        );
        if result.program_result != TransactionProgramResult::Success {
            assert_eq!(result.resulting_accounts, accounts);
        }
        result.program_result
    }

    fn signs(&self, message: &[u8; 32]) -> [u8; 64] {
        self.key.sign(&signed(message)).to_bytes()
    }
}

#[test]
fn a_key_signs_the_prefix_and_never_the_bare_message() {
    let world = World::new();
    let close = world.close();
    let mollusk = at(1);

    let good = world.advance(u64::MAX, std::slice::from_ref(&close), |d| world.signs(d));
    process_transaction(
        &mollusk,
        &good.iter().collect::<Vec<_>>(),
        &world.accounts,
        &[Check::success()],
    );

    // What a login challenge would have the key sign: 32 bytes, no prefix.
    let bare = world.advance(u64::MAX, &[close], |d| world.key.sign(d).to_bytes());
    process_transaction(
        &mollusk,
        &bare.iter().collect::<Vec<_>>(),
        &world.accounts,
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );
}

#[test]
fn a_nonce_accounts_keypair_cannot_spend_it_as_a_vector() {
    let nonce = Address::new_unique();
    let thief = Address::new_unique();
    let accounts = vec![
        (nonce, nonce_account(&Address::new_unique(), 0)),
        (thief, Account::new(0, 0, &Address::default())),
    ];
    // The nonce account's own keypair signs a top-level Withdraw or Close.
    for data in [[&[3u8][..], &RENT.to_le_bytes()].concat(), vec![4u8]] {
        let ix = Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(nonce, true),
                AccountMeta::new(thief, false),
            ],
            data,
        };
        let result = at(5).process_instruction(&ix, &accounts);
        assert!(
            result.program_result.is_err(),
            "{:?}",
            result.program_result
        );
    }
}

#[test]
fn a_nonce_account_is_not_a_vector_of_a_nonce_account() {
    let fake = Address::new_unique();
    let new_nonce = Address::new_unique();
    // Shorter than a vector account's header.
    let accounts = vec![
        (
            new_nonce,
            Account::new(RENT, NonceAccount::LEN, &PROGRAM_ID),
        ),
        (fake, nonce_account(&Address::new_unique(), 1)),
    ];
    let init = create_initialize_nonce_instruction(&new_nonce, &fake);
    let result = at(5).process_instruction(&init, &accounts);
    assert!(
        result.program_result.is_err(),
        "{:?}",
        result.program_result
    );
}

#[test]
fn a_vector_closes_after_the_slot_it_was_created_in() {
    let world = World::new();
    let close = world.close();
    let transaction = world.advance(u64::MAX, &[close], |d| world.signs(d));
    let transaction: Vec<_> = transaction.iter().collect();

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
        let withdraw = create_passthrough_instruction(
            &[PassthroughSigner::vector(&ED25519, &world.identity)],
            &[create_withdraw_subinstruction(
                &ED25519,
                &world.identity,
                &world.receiver,
                lamports,
            )],
        );
        let transaction = world.advance(u64::MAX, &[withdraw], |d| world.signs(d));
        let transaction: Vec<_> = transaction.iter().collect();
        // Slot 0 is the slot the account was created in.
        process_transaction(&at(0), &transaction, &world.accounts, &[check]);
    }
}

#[test]
fn a_signature_is_good_through_its_valid_until_slot() {
    let world = World::new();
    let post = [world.close()];
    let transaction = world.advance(5, &post, |d| world.signs(d));
    // The one-signer helper with `Some(5)` signs the same transaction.
    assert_eq!(
        [
            sign_ed25519_advance(&world.key, &NONCE, &[], &post, None, Some(5)),
            post.to_vec()
        ]
        .concat(),
        transaction
    );
    let transaction: Vec<_> = transaction.iter().collect();

    process_transaction(&at(5), &transaction, &world.accounts, &[Check::success()]);
    process_transaction(
        &at(6),
        &transaction,
        &world.accounts,
        &[Check::err(VectorError::Expired.into())],
    );

    // No one else can extend it: the message covers `valid_until`.
    let mut extended = transaction
        .iter()
        .map(|ix| (*ix).clone())
        .collect::<Vec<_>>();
    extended[1].data[1..9].copy_from_slice(&100u64.to_le_bytes());
    process_transaction(
        &at(6),
        &extended.iter().collect::<Vec<_>>(),
        &world.accounts,
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );
}

#[test]
fn eip191_takes_a_wallets_v() {
    let key = Secp256k1SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
    let address = eip191_eth_address(&key);
    let (vector, _) = find_vector_pda(&EIP191, &address);
    let account = build_vector_account(NONCE, &EIP191, &address, 10_000_000_000, &address);
    let receiver = Address::new_unique();
    let post = create_passthrough_instruction(
        &[PassthroughSigner::vector(&EIP191, &address)],
        &[create_close_subinstruction(&EIP191, &address, &receiver)],
    );
    let advance = sign_advance_instructions(
        AdvanceSigner::new(&EIP191, &address),
        &NONCE,
        |message| sign_message_eip191(&key, message),
        &[],
        std::slice::from_ref(&post),
        None,
        None,
    );
    let accounts = vec![
        (vector, account),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    for add in [0, 27] {
        let [mut verify, advance] = advance.clone().try_into().unwrap();
        // `v` ends the signature, which ends the `Verify`.
        *verify.data.last_mut().unwrap() += add;
        process_transaction(
            &at(1),
            &[&verify, &advance, &post],
            &accounts,
            &[Check::success()],
        );
    }
}

/// The eight points of order dividing 8, in their canonical encodings.
const SMALL_ORDER: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

fn unhex(hex: &str) -> [u8; 32] {
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

/// A point of small order cannot sign, or lets anyone sign: neither is a key.
/// Nor is a second encoding of a point, y at least p, nor bytes that are no
/// point. `Initialize` stores a key as given, so the Ed25519 verifier
/// refuses each of them when it signs, even with a signature that a
/// verifier without the check accepts.
#[test]
fn ed25519_verify_refuses_small_order_non_canonical_and_off_curve_keys() {
    let mollusk = mollusk();

    // y = p, p + 1 and p + 2: second encodings of the points with y = 0, 1
    // and 2, with either sign bit.
    let mut weak: Vec<[u8; 32]> = Vec::new();
    for (low, high) in [(0xedu8, 0x7fu8), (0xee, 0x7f), (0xef, 0x7f)] {
        for sign in [0u8, 0x80] {
            let mut key = [0xff; 32];
            key[0] = low;
            key[31] = high | sign;
            weak.push(key);
        }
    }
    // The eight canonical ones. Dalek calls each one weak: these are the
    // torsion points.
    for hex in SMALL_ORDER {
        let key = unhex(hex);
        assert!(
            ed25519_dalek::VerifyingKey::from_bytes(&key)
                .unwrap()
                .is_weak(),
            "{hex}"
        );
        weak.push(key);
    }
    // Bytes that are not a point of the curve.
    let off_curve = (2u8..)
        .map(|byte| [byte; 32])
        .find(|key| ed25519_dalek::VerifyingKey::from_bytes(key).is_err())
        .unwrap();
    weak.push(off_curve);

    let mut forged = 0;
    for key in weak {
        let (vector, _) = find_vector_pda(&ED25519, &key);
        let accounts = [(
            vector,
            build_vector_account(NONCE, &ED25519, &key, 10_000_000_000, &key),
        )];
        let message = advance_message(
            &[(AdvanceSigner::new(&ED25519, &key), NONCE)],
            &[],
            &[],
            None,
            None,
        );
        // No one holds a secret for these keys, and no one needs one: with
        // `s = 0` and `R` a small-order point, the equation a verifier
        // checks holds for about one `R` in eight. Dalek's `verify` is such
        // a verifier, and finds the signature that it accepts.
        let signature = SMALL_ORDER
            .iter()
            .map(|r| [unhex(r), [0; 32]].concat())
            .find(|signature| {
                let signature = ed25519_dalek::Signature::from_slice(signature).unwrap();
                ed25519_dalek::VerifyingKey::from_bytes(&key)
                    .is_ok_and(|key| key.verify(&signed(&message), &signature).is_ok())
            });
        forged += signature.is_some() as usize;
        let signature = signature.unwrap_or(vec![0; 64]);
        let transaction = create_advance_instructions(
            &message,
            &[(AdvanceSigner::new(&ED25519, &key), &signature)],
            None,
        );
        let result = process_transaction(
            &mollusk,
            &transaction.iter().collect::<Vec<_>>(),
            &accounts,
            &[],
        );
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature),
            "{key:02x?}"
        );
        assert_eq!(result.resulting_accounts, accounts, "{key:02x?}");
    }
    // The check is what refuses them: without it, these land.
    assert!(forged > 0, "no forgery to refuse");
    println!("ed25519: {forged} forged signatures for weak keys refused");
}

/// The zero address verifies nothing, and marks what is not a vector
/// account: no account is created with it.
#[test]
fn initialize_refuses_the_zero_verifier() {
    let (system, system_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let nobody = Address::default();
    let key = ed25519_pubkey(&SigningKey::from_bytes(&[5; 32]));
    for (verifier, expected) in [
        (
            &nobody,
            mollusk_svm::result::ProgramResult::Failure(ProgramError::IncorrectProgramId),
        ),
        (&ED25519, mollusk_svm::result::ProgramResult::Success),
    ] {
        let init = create_initialize_instruction(&payer, verifier, &key);
        let (vector, _) = find_vector_pda(verifier, &key);
        let accounts = [
            (payer, Account::new(1_000_000_000, 0, &system)),
            (vector, Account::default()),
            (system, system_account.clone()),
            (
                *verifier,
                mollusk_svm::program::create_program_account_loader_v3(verifier),
            ),
        ];
        let result = mollusk().process_instruction(&init, &accounts);
        assert_eq!(result.program_result, expected);
    }
}

/// Anyone can assign an account of zeros to the program, as long as a
/// vector account. It is not one: listed as a signer, it is refused before
/// any `Verify` is looked for.
#[test]
fn advance_refuses_a_zeroed_account_of_the_program() {
    let world = World::new();
    let (system, system_account) = keyed_account_for_system_program();
    let zeroed = Address::new_unique();
    let mut accounts = world.accounts.clone();
    accounts.push((
        zeroed,
        Account::new(10_000_000, VectorAccount::HEADER_LEN + 32, &PROGRAM_ID),
    ));
    accounts.push((system, system_account));

    // Something before it, where its `Verify` would be: of the zero
    // address, the System program, as the zeroed header says.
    let before = transfer(&world.receiver, &world.receiver, 0);
    let signer = AdvanceSigner::new(&ED25519, &world.identity);
    let mut advance = create_advance_instructions(&[0; 32], &[(signer, &[])], None).remove(1);
    advance.accounts[0].pubkey = zeroed;
    assert_eq!(
        world.run(&[before, advance], &accounts),
        TransactionProgramResult::Failure(1, ProgramError::InvalidAccountData)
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

    let [_, advance] = world.signed_advance().try_into().unwrap();
    assert_eq!(
        world.run(&[advance], &accounts),
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );

    let before = transfer(&world.receiver, &world.receiver, 0);
    let signed = world.advance_after(std::slice::from_ref(&before), u64::MAX, &[], |d| {
        world.signs(d)
    });
    let [before, _, advance] = signed.try_into().unwrap();
    assert_eq!(
        world.run(&[before, advance], &accounts),
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
}

/// A verifier called with the account alone answers `Expand`, and succeeds
/// without checking a signature. It names no message, so it is no `Verify`.
#[test]
fn advance_refuses_an_expand_where_its_verify_should_be() {
    let world = World::new();
    let [mut expand, advance] = world.signed_advance().try_into().unwrap();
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

    let [verify, advance] = world.signed_advance().try_into().unwrap();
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
    let (vector, _) = find_vector_pda(&other, &world.identity);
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
    let message = advance_message(
        &[(AdvanceSigner::new(&other, &world.identity), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let mut transaction = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner::new(&other, &world.identity),
            &world.signs(&message),
        )],
        None,
    );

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
/// this message. It says nothing about the account the `Advance` lists.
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

    let signer = AdvanceSigner::new(&ED25519, &world.identity);
    let message = advance_message(&[(signer, NONCE)], &[], &[], None, None);
    let signature = world.signs(&message);
    let mut transaction = create_advance_instructions(&message, &[(signer, &signature[..])], None);
    transaction[0].accounts[0].pubkey = twin;
    assert_eq!(
        world.run(&transaction, &accounts),
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
}

/// The message is of the transaction as it was signed: its instructions, in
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
    let signed = world.advance(u64::MAX, &[one, two], |d| world.signs(d));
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

/// The nonce moves to the message, so a transaction lands once: afterwards
/// its `Verify` still passes, and the `Advance` makes another message, of
/// the nonce the account holds now.
#[test]
fn advance_refuses_a_transaction_replayed_after_the_nonce_moved() {
    let world = World::new();
    let transaction = world.signed_advance();
    let landed = process_transaction(
        &at(1),
        &transaction.iter().collect::<Vec<_>>(),
        &world.accounts,
        &[Check::success()],
    );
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
    let transaction = world.signed_advance();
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
    let mut transaction = world.signed_advance();
    assert_eq!(transaction[0].data[0], 0);
    transaction[0].data[0] = 2;
    assert_eq!(
        world.run(&transaction, &world.accounts),
        TransactionProgramResult::Failure(0, ProgramError::InvalidInstructionData)
    );
}
