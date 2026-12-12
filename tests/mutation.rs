//! Randomized hardening: one valid transaction, the `Verify`s of an Ed25519
//! signer over a nonce account and of an XMSS signer, their `Advance`, then
//! a `Passthrough` withdrawal. Every change to the data or the accounts of
//! any of the four must fail and leave every account as it was. The
//! signatures are made once; no key signs twice.

use std::collections::BTreeMap;

use ed25519_dalek::{Signer, SigningKey};
use mollusk_svm::result::types::TransactionProgramResult;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_passthrough_instruction,
    create_withdraw_instruction, find_vector_pda, signed, signed_nonce, AdvanceSigner,
    PassthroughSigner, ID as PROGRAM_ID,
};
use solana_xmss::hazmat::SecretKey;

use crate::common::{at, build_vector_account, process_transaction, NONCE};
use crate::keys::{ed25519_pubkey, xmss_identity, xmss_next_key, ED25519, XMSS};
use crate::rotation::fill;

const ITERATIONS: usize = 1_500;
const FUNDS: u64 = 10_000_000_000;
const FIRST: [u8; 32] = [0x11; 32];

/// A fixed stream, so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn any_change_to_a_signed_transaction_fails_and_changes_nothing() {
    let ed25519 = SigningKey::from_bytes(&[3; 32]);
    let alice = ed25519_pubkey(&ed25519);
    let (alice_vector, _) = find_vector_pda(&ED25519, &alice);
    let nonce = Address::new_from_array([0x42; 32]);

    let mut state = 7;
    let xmss = SecretKey::generate(fill(&mut state)).unwrap();
    let bob_key = xmss.verifying_key().to_bytes();
    let bob = xmss_identity(&bob_key);
    // Bob keeps his key: leaf 0 signs, leaf 1 is next.
    let bob_next = xmss_next_key(&bob_key, 1);
    let (bob_vector, _) = find_vector_pda(&XMSS, &bob);

    let receiver = Address::new_unique();
    // Named by no instruction, as signed.
    let stranger = Address::new_unique();
    let accounts = vec![
        (
            alice_vector,
            build_vector_account(NONCE, &ED25519, &alice, FUNDS, &alice),
        ),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
        (
            nonce,
            Account {
                lamports: 1_500_000,
                data: [&FIRST[..], alice_vector.as_ref(), &0u64.to_le_bytes()].concat(),
                owner: PROGRAM_ID,
                executable: false,
                rent_epoch: 0,
            },
        ),
        (
            bob_vector,
            build_vector_account(NONCE, &XMSS, &bob, FUNDS, &bob),
        ),
        (stranger, Account::new(1_000_000, 0, &Address::default())),
    ];

    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &alice)],
        &[create_withdraw_instruction(
            &find_vector_pda(&ED25519, &alice).0,
            &receiver,
            1_000,
        )],
    );
    let signers = [
        AdvanceSigner {
            nonce_account: Some(nonce),
            ..AdvanceSigner::new(&ED25519, &alice)
        },
        AdvanceSigner {
            next_key: &bob_next,
            ..AdvanceSigner::new(&XMSS, &bob)
        },
    ];
    let message = advance_message(
        &[
            (signers[0], signed_nonce(&FIRST, &NONCE)),
            (signers[1], NONCE),
        ],
        &[],
        std::slice::from_ref(&passthrough),
        None,
        None,
    );
    let alice_signature = ed25519.sign(&signed(&message)).to_bytes();
    let bob_signature = xmss
        .sign_at(
            0,
            &solana_vector_sdk::signed_hash(&message),
            fill(&mut state),
        )
        .unwrap();
    let mut transaction = create_advance_instructions(
        &message,
        &[
            (signers[0], &alice_signature[..]),
            (signers[1], bob_signature.as_bytes()),
        ],
        None,
    );
    transaction.push(passthrough);

    let mollusk = at(1);
    let run = |transaction: &[Instruction]| {
        process_transaction(
            &mollusk,
            &transaction.iter().collect::<Vec<_>>(),
            &accounts,
            &[],
        )
    };

    // As signed, it lands.
    let result = run(&transaction);
    assert_eq!(result.program_result, TransactionProgramResult::Success);
    for (holder, what) in [(2, "Alice's nonce account"), (3, "Bob's vector")] {
        assert_eq!(
            result.resulting_accounts[holder].1.data[..32],
            message,
            "{what} moves to the message"
        );
    }

    let keys: Vec<Address> = accounts.iter().map(|(key, _)| *key).collect();
    let mut rng = Rng(0x5eed);
    let mut errors = BTreeMap::<String, usize>::new();
    let mut tried = 0;
    while tried < ITERATIONS {
        let mut changed = transaction.clone();
        let instruction = &mut changed[rng.below(transaction.len())];
        match rng.below(6) {
            // Flip one bit of the data.
            0 => {
                let at = rng.below(instruction.data.len());
                instruction.data[at] ^= 1 << rng.below(8);
            }
            // Cut the data short.
            1 => {
                let len = rng.below(instruction.data.len());
                instruction.data.truncate(len);
            }
            // One byte more, at the end.
            2 => instruction.data.push(rng.next() as u8),
            // One byte more, anywhere.
            3 => {
                let at = rng.below(instruction.data.len() + 1);
                instruction.data.insert(at, rng.next() as u8);
            }
            // Another account in one place.
            4 => {
                let at = rng.below(instruction.accounts.len());
                instruction.accounts[at].pubkey = keys[rng.below(keys.len())];
            }
            // Two accounts swapped. Two places naming one account are the
            // same account: the runtime gives it the same flags in both, so
            // swapping them changes nothing.
            _ => {
                let a = rng.below(instruction.accounts.len());
                let b = rng.below(instruction.accounts.len());
                if instruction.accounts[a].pubkey == instruction.accounts[b].pubkey {
                    continue;
                }
                instruction.accounts.swap(a, b);
            }
        }
        if changed == transaction {
            continue;
        }
        tried += 1;

        let result = run(&changed);
        let TransactionProgramResult::Failure(_, error) = &result.program_result else {
            let diff: Vec<_> = transaction
                .iter()
                .zip(&changed)
                .enumerate()
                .filter(|(_, (a, b))| a != b)
                .map(|(i, (a, b))| {
                    let metas: Vec<_> = a
                        .accounts
                        .iter()
                        .zip(&b.accounts)
                        .enumerate()
                        .filter(|(_, (x, y))| x != y)
                        .map(|(j, (x, y))| format!("meta {j}: {} -> {}", x.pubkey, y.pubkey))
                        .collect();
                    let first = a.data.iter().zip(&b.data).position(|(x, y)| x != y);
                    format!(
                        "instruction {i}: data len {} -> {}, first differing byte {first:?}, {metas:?}",
                        a.data.len(),
                        b.data.len()
                    )
                })
                .collect();
            panic!("a changed transaction landed: {diff:#?}");
        };
        *errors.entry(format!("{error:?}")).or_default() += 1;
        for ((key, before), (_, after)) in accounts.iter().zip(&result.resulting_accounts) {
            assert_eq!(before, after, "{key} changed in a failed transaction");
        }
    }
    println!("{tried} changed transactions, all refused: {errors:#?}");
}
