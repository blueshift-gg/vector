//! Randomized hardening: one valid transaction, the `Verify`s of an Ed25519
//! signer over a nonce account and of an XMSS signer, their `Advance`, then
//! a `Passthrough` withdrawal. Every change to the data or the accounts of
//! any of the four must fail and leave every account as it was. The
//! signatures are made once; no key signs twice.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use mollusk_svm::result::types::TransactionProgramResult;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_xmss::hazmat::SecretKey;
use vector_signer::{
    create_withdraw_instruction, execute, signed_hash, Approval, Options, VectorSigner,
    ID as PROGRAM_ID,
};

use crate::common::{at, build_vector_account, process_transaction, NONCE};
use crate::keys::{
    ed25519, ed25519_pubkey, signature_len, xmss_identity, xmss_next_key, ED25519, XMSS,
};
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
    let alice_key = SigningKey::from_bytes(&[3; 32]);
    let alice = ed25519_pubkey(&alice_key);
    let nonce = Address::new_from_array([0x42; 32]);

    let mut state = 7;
    let xmss = SecretKey::generate(fill(&mut state)).unwrap();
    let bob_key = xmss.verifying_key().to_bytes();
    let bob = xmss_identity(&bob_key);
    // Bob keeps his key: leaf 0 signs, leaf 1 is next.
    let bob_next = xmss_next_key(&bob_key, 1);
    let mut one = ed25519(&alice_key);
    let alice_vector = one.address();
    let mut two = VectorSigner::new(XMSS, &bob, signature_len(&XMSS), |digest| {
        let signature = xmss.sign_at(0, &signed_hash(digest), fill(&mut state));
        Ok(signature.unwrap().as_bytes().to_vec())
    })
    .with_next_key(&bob_next);
    let bob_vector = two.address();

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

    let signers = &mut [
        Approval {
            nonce_account: Some((nonce, FIRST)),
            ..one.at(NONCE)
        },
        two.at(NONCE),
    ];
    let withdraw = create_withdraw_instruction(&alice_vector, &receiver, 1_000);
    let payer = Address::new_unique();
    let executed = execute(signers, &payer, &[withdraw], &Options::default()).unwrap();
    let (transaction, digest) = (executed.instructions, executed.next_nonce);

    let mollusk = at(1);
    let run =
        |transaction: &[Instruction]| process_transaction(&mollusk, transaction, &accounts, &[]);

    // As signed, it lands.
    let result = run(&transaction);
    assert_eq!(result.program_result, TransactionProgramResult::Success);
    for (holder, what) in [(2, "Alice's nonce account"), (3, "Bob's vector")] {
        assert_eq!(
            result.resulting_accounts[holder].1.data[..32],
            digest,
            "{what} moves to the digest"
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
