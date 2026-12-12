//! `execute`, the client's one call: it builds the whole transaction, in
//! order, for any signers.

use std::cell::RefCell;

use ed25519_dalek::{Signer as _, SigningKey};
use mollusk_svm::{program::keyed_account_for_system_program, result::Check, Mollusk};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_system_interface::instruction::transfer;
use solana_vector_sdk::{
    create_withdraw_instruction, execute, signed, Approval, Options, VectorSigner,
};

use crate::common::{build_vector_account, mollusk, process_transaction, refs, NONCE};
use crate::keys::{ed25519_pubkey, ED25519};

const FUNDS: u64 = 10_000_000_000;

fn signer(seed: u8) -> VectorSigner<'static> {
    let key = SigningKey::from_bytes(&[seed; 32]);
    VectorSigner::new(ED25519, &ed25519_pubkey(&key), move |message| {
        Ok(key.sign(&signed(message)).to_vec())
    })
}

/// The vector account of `signer` at `NONCE`, and its system account.
fn accounts(signer: &VectorSigner) -> [(Address, Account); 2] {
    let vector = build_vector_account(NONCE, &ED25519, &signer.identity, FUNDS, &signer.identity);
    [
        (signer.address(), vector),
        (
            signer.system_address(),
            Account::new(FUNDS, 0, &Address::default()),
        ),
    ]
}

fn send(
    mollusk: &Mollusk,
    instructions: &[Instruction],
    accounts: &[(Address, Account)],
    checks: &[Check],
) -> Vec<(Address, Account)> {
    process_transaction(mollusk, &refs(instructions), accounts, checks).resulting_accounts
}

/// Two accounts act in one transaction, one of them also as its system
/// account, beside instructions that neither signs. The nonce it returns is
/// the one that the next transaction, signed before this one lands, needs.
#[test]
fn accounts_act_by_either_address_and_in_a_chain() {
    let mollusk = mollusk();
    let (mut one, mut two) = (signer(1), signer(2));
    let (payer, receiver) = (Address::new_unique(), Address::new_unique());
    let instructions = [
        create_withdraw_instruction(&one.address(), &receiver, 1_000_000),
        transfer(&one.system_address(), &receiver, 2_000_000),
        create_withdraw_instruction(&two.address(), &receiver, 4_000_000),
    ];
    let mut world = [accounts(&one), accounts(&two)].concat();
    world.extend([
        (payer, Account::new(FUNDS, 0, &Address::default())),
        (receiver, Account::new(FUNDS, 0, &Address::default())),
        keyed_account_for_system_program(),
    ]);

    let first = execute(
        &mut [one.at(NONCE), two.at(NONCE)],
        &payer,
        &instructions,
        &Options {
            before: &[transfer(&payer, &receiver, 8_000_000)],
            after: &[transfer(&payer, &receiver, 16_000_000)],
            valid_until: Some(u64::MAX - 1),
        },
    )
    .unwrap();
    let second = execute(
        &mut [two.at(first.next_nonce)],
        &payer,
        &instructions[2..],
        &Options::default(),
    )
    .unwrap();

    let landed = |lamports| {
        [
            Check::success(),
            Check::account(&receiver).lamports(FUNDS + lamports).build(),
        ]
    };
    let world = send(&mollusk, &first.instructions, &world, &landed(31_000_000));
    send(&mollusk, &second.instructions, &world, &landed(35_000_000));
}

/// With nothing to run it only moves the nonce.
#[test]
fn nothing_to_run_moves_the_nonce() {
    let mut one = signer(1);
    let world = accounts(&one);
    let cancel = execute(
        &mut [one.at(NONCE)],
        &Address::new_unique(),
        &[],
        &Options::default(),
    )
    .unwrap();
    assert_eq!(cancel.instructions.len(), 2);
    let world = send(
        &mollusk(),
        &cancel.instructions,
        &world,
        &[Check::success()],
    );
    assert_eq!(world[0].1.data[..32], cancel.next_nonce);
}

/// A one-time key is spent by signing. It signs after every other signer, and
/// not at all if one refuses or the transaction can't be built.
#[test]
fn a_one_time_key_is_not_spent_on_a_transaction_that_fails_to_build() {
    let asked = RefCell::new(vec![]);
    let fake = |name: &'static str, next_key: &[u8], refuses: bool| VectorSigner {
        next_key: next_key.to_vec(),
        ..VectorSigner::new(ED25519, name.as_bytes(), {
            let asked = &asked;
            move |_| {
                asked.borrow_mut().push(name);
                match refuses {
                    true => Err("refused".into()),
                    false => Ok(vec![0; 64]),
                }
            }
        })
    };
    let payer = Address::new_unique();
    let run = |signers: &mut [Approval], instructions: &[Instruction]| {
        execute(signers, &payer, instructions, &Options::default())
            .map(|_| ())
            .map_err(|error| error.to_string())
    };

    let mut once = fake("once", b"next", false);
    let mut often = fake("often", b"", false);
    run(&mut [once.at(NONCE), often.at(NONCE)], &[]).unwrap();
    assert_eq!(*asked.borrow(), ["often", "once"]);

    asked.borrow_mut().clear();
    let mut refuses = fake("refuses", b"", true);
    run(&mut [once.at(NONCE), refuses.at(NONCE)], &[]).unwrap_err();
    assert_eq!(*asked.borrow(), ["refuses"]);

    asked.borrow_mut().clear();
    let foreign = transfer(&payer, &payer, 1);
    run(&mut [once.at(NONCE)], &[foreign]).unwrap_err();
    run(&mut [], &[]).unwrap_err();
    assert!(asked.borrow().is_empty());
}
