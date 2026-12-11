//! Several signers in one `Advance`. Each signs the same message: the
//! transaction without the `Verify`s, which hold the signatures.

use ed25519_dalek::{Signer, SigningKey};
use mollusk_svm::{result::types::TransactionProgramResult, Mollusk};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use vector_adapter::{ed25519_pubkey, sign_advance_instructions_ed25519, ED25519};
use vector_core::{
    advance_message, create_multi_advance_instructions, create_passthrough_instruction,
    create_withdraw_subinstruction, find_vector_pda, signer_digest, AdvanceSigner, Scheme,
    VectorError, NEVER_EXPIRES,
};

use crate::common::{
    build_vector_account, expected_advanced_data, mollusk, process_transaction, NONCE,
};

const FUNDS: u64 = 5_000_000_000;

/// Two accounts, and somewhere to send to.
struct World {
    mollusk: Mollusk,
    alice: SigningKey,
    bob: SigningKey,
    receiver: Address,
    accounts: Vec<(Address, Account)>,
}

impl World {
    fn new() -> Self {
        let mollusk = mollusk();
        let alice = SigningKey::from_bytes(&[1; 32]);
        let bob = SigningKey::from_bytes(&[2; 32]);
        let receiver = Address::new_unique();
        let mut accounts = vec![(receiver, Account::new(1_000_000, 0, &Address::default()))];
        for (scheme, identity) in [
            (&ED25519, ed25519_pubkey(&alice).to_vec()),
            (&ED25519, ed25519_pubkey(&bob).to_vec()),
        ] {
            let (vector, _) = find_vector_pda(scheme, &identity);
            accounts.push((
                vector,
                build_vector_account(NONCE, scheme, &identity, FUNDS, &identity),
            ));
        }
        Self {
            mollusk,
            alice,
            bob,
            receiver,
            accounts,
        }
    }

    /// A `Passthrough` withdrawing `lamports` from the account to the receiver.
    fn withdraw(&self, scheme: &Scheme, identity: &[u8], lamports: u64) -> Instruction {
        let withdraw = create_withdraw_subinstruction(scheme, identity, &self.receiver, lamports);
        create_passthrough_instruction(scheme, identity, &[withdraw])
    }

    /// Alice and Bob sign one `Advance`; each then withdraws from their own
    /// account. Returns the transaction, `[Alice's Verify, Bob's Verify,
    /// Advance, withdraw, withdraw]`, and their two digests.
    fn alice_and_bob(&self) -> (Vec<Instruction>, [u8; 32], [u8; 32]) {
        self.alice_and_bob_until(NEVER_EXPIRES)
    }

    /// [`Self::alice_and_bob`], good through slot `valid_until`.
    fn alice_and_bob_until(&self, valid_until: u64) -> (Vec<Instruction>, [u8; 32], [u8; 32]) {
        let alice = ed25519_pubkey(&self.alice);
        let bob = ed25519_pubkey(&self.bob);
        let post = [
            self.withdraw(&ED25519, &alice, 1_000_000_000),
            self.withdraw(&ED25519, &bob, 2_000_000_000),
        ];
        let message = advance_message(
            valid_until,
            &[
                AdvanceSigner::new(&ED25519, &alice),
                AdvanceSigner::new(&ED25519, &bob),
            ],
            &[],
            &post,
            None,
        );
        let alice_digest =
            signer_digest(&message, &NONCE, &find_vector_pda(&ED25519, &alice).0, &[]);
        let bob_digest = signer_digest(&message, &NONCE, &find_vector_pda(&ED25519, &bob).0, &[]);
        let alice_signature = self
            .alice
            .sign(&vector_core::signed(&alice_digest))
            .to_bytes();
        let bob_signature = self.bob.sign(&vector_core::signed(&bob_digest)).to_bytes();
        let mut transaction = create_multi_advance_instructions(
            valid_until,
            &message,
            &[
                (AdvanceSigner::new(&ED25519, &alice), &alice_signature[..]),
                (AdvanceSigner::new(&ED25519, &bob), &bob_signature[..]),
            ],
        );
        transaction.extend(post);
        (transaction, alice_digest, bob_digest)
    }

    fn run(
        &self,
        transaction: &[Instruction],
        accounts: &[(Address, Account)],
    ) -> (TransactionProgramResult, Vec<(Address, Account)>) {
        let result = process_transaction(
            &self.mollusk,
            &transaction.iter().collect::<Vec<_>>(),
            accounts,
            &[],
        );
        (result.program_result, result.resulting_accounts)
    }

    /// A changed transaction must fail and leave every account as it was.
    fn assert_rejected(&self, transaction: &[Instruction], what: &str) {
        // An address the change introduced still needs an account to load.
        let mut accounts = self.accounts.clone();
        for meta in transaction.iter().flat_map(|ix| &ix.accounts) {
            let known = accounts.iter().any(|(key, _)| *key == meta.pubkey);
            let builtin = [vector_core::INSTRUCTIONS_SYSVAR_ID, vector_core::PROGRAM_ID];
            if !known && !builtin.contains(&meta.pubkey) {
                accounts.push((meta.pubkey, Account::default()));
            }
        }
        let (result, after) = self.run(transaction, &accounts);
        assert_ne!(result, TransactionProgramResult::Success, "{what}");
        assert_eq!(after, accounts, "{what}");
    }
}

#[test]
fn two_schemes_sign_one_advance() {
    let world = World::new();
    let (transaction, alice_digest, bob_digest) = world.alice_and_bob();
    let (result, after) = world.run(&transaction, &world.accounts);
    assert_eq!(result, TransactionProgramResult::Success);

    let account = |key: &Address| &after.iter().find(|(k, _)| k == key).unwrap().1;
    let alice = ed25519_pubkey(&world.alice);
    let bob = ed25519_pubkey(&world.bob);
    let (alice_vector, _) = find_vector_pda(&ED25519, &alice);
    let (bob_vector, _) = find_vector_pda(&ED25519, &bob);
    // Each account's next nonce is its own digest of the shared message.
    assert_ne!(alice_digest, bob_digest);
    assert_eq!(
        account(&alice_vector).data,
        expected_advanced_data(alice_digest, &ED25519, &alice, &alice)
    );
    assert_eq!(
        account(&bob_vector).data,
        expected_advanced_data(bob_digest, &ED25519, &bob, &bob)
    );
    assert_eq!(account(&alice_vector).lamports, FUNDS - 1_000_000_000);
    assert_eq!(account(&bob_vector).lamports, FUNDS - 2_000_000_000);
    assert_eq!(account(&world.receiver).lamports, 1_000_000 + 3_000_000_000);

    // Both nonces moved, so the same transaction cannot land twice: the
    // signatures are over digests of the nonces the accounts held.
    let (replay, _) = world.run(&transaction, &after);
    assert_eq!(
        replay,
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );
}

/// The message covers every instruction but the `Verify`s; a `Verify` is on
/// that message and its signer's account, and holds a signature that only
/// verifies as it is. So no single change to the transaction survives, but
/// one that changes nothing: whether the message's address is writable.
#[test]
fn every_change_to_the_transaction_is_rejected() {
    let world = World::new();
    let (transaction, ..) = world.alice_and_bob();
    let stranger = Address::new_unique();
    let message = transaction[0].accounts[1].pubkey;

    for i in 0..transaction.len() {
        for byte in 0..transaction[i].data.len() {
            let mut changed = transaction.clone();
            changed[i].data[byte] ^= 1;
            world.assert_rejected(&changed, &format!("instruction {i}, data byte {byte}"));
        }
        for extra in [true, false] {
            let mut changed = transaction.clone();
            if extra {
                changed[i].data.push(0);
            } else {
                changed[i].data.pop();
            }
            world.assert_rejected(&changed, &format!("instruction {i}, data length"));
        }
        for account in 0..transaction[i].accounts.len() {
            let what = format!("instruction {i}, account {account}");
            let mut changed = transaction.clone();
            changed[i].accounts[account].pubkey = stranger;
            world.assert_rejected(&changed, &what);
            // A transaction has one writable flag per address, not per
            // instruction, and the runtime ignores it for sysvars and programs.
            let key = transaction[i].accounts[account].pubkey;
            if ![vector_core::INSTRUCTIONS_SYSVAR_ID, vector_core::PROGRAM_ID].contains(&key) {
                let mut changed = transaction.clone();
                let writable = changed
                    .iter()
                    .flat_map(|ix| &ix.accounts)
                    .any(|meta| meta.pubkey == key && meta.is_writable);
                for meta in changed.iter_mut().flat_map(|ix| &mut ix.accounts) {
                    if meta.pubkey == key {
                        meta.is_writable = !writable;
                    }
                }
                if key == message {
                    // The message is an account of the `Verify`s alone, so
                    // no signature covers its flag. No account is there and
                    // nobody can write to it: the transaction lands as signed.
                    assert_eq!(
                        world.run(&changed, &world.accounts),
                        world.run(&transaction, &world.accounts),
                        "{what}"
                    );
                } else {
                    world.assert_rejected(&changed, &what);
                }
            }
            let mut changed = transaction.clone();
            changed[i].accounts.remove(account);
            world.assert_rejected(&changed, &what);
        }
        let mut changed = transaction.clone();
        changed.remove(i);
        world.assert_rejected(&changed, &format!("without instruction {i}"));
    }
}

#[test]
fn advance_errors() {
    let world = World::new();
    let (transaction, ..) = world.alice_and_bob();
    const ADVANCE: usize = 2;
    let failure = |index, error| TransactionProgramResult::Failure(index, error);

    // A signature that is not the account's: Bob's verifier refuses it.
    let mut wrong_signature = transaction.clone();
    *wrong_signature[1].data.last_mut().unwrap() ^= 1;
    assert_eq!(
        world.run(&wrong_signature, &world.accounts).0,
        failure(1, ProgramError::MissingRequiredSignature)
    );

    // No account to verify.
    let mut no_signers = transaction.clone();
    no_signers[ADVANCE].accounts.drain(..2);
    assert_eq!(
        world.run(&no_signers, &world.accounts).0,
        failure(ADVANCE, ProgramError::NotEnoughAccountKeys)
    );

    // The last account is not the instructions sysvar.
    let mut no_sysvar = transaction.clone();
    no_sysvar[ADVANCE].accounts.pop();
    assert_eq!(
        world.run(&no_sysvar, &world.accounts).0,
        failure(ADVANCE, ProgramError::UnsupportedSysvar)
    );

    // An account the program does not own. Its verifier does not care whose
    // it is: `Advance` does.
    let mut foreign = world.accounts.clone();
    foreign[1].1.owner = Address::new_unique();
    assert_eq!(
        world.run(&transaction, &foreign).0,
        failure(ADVANCE, ProgramError::InvalidAccountOwner)
    );

    // Called from inside another instruction, where the instruction list is
    // not the caller's.
    let alice = ed25519_pubkey(&world.alice);
    let outer = create_passthrough_instruction(&ED25519, &alice, &[transaction[ADVANCE].clone()]);
    let mut by_cpi = sign_advance_instructions_ed25519(
        &world.alice,
        &NONCE,
        &[],
        std::slice::from_ref(&outer),
        None,
        None,
    );
    by_cpi.push(outer);
    assert_eq!(
        world.run(&by_cpi, &world.accounts).0,
        failure(2, VectorError::NotTopLevel.into())
    );
}

/// The `Verify`s are in the signers' order: the `Advance` looks for each
/// signer's where it is listed. Swapped, each is about the other's account.
#[test]
fn advance_refuses_verifies_in_another_order_than_its_signers() {
    let world = World::new();
    let (mut transaction, ..) = world.alice_and_bob();
    transaction.swap(0, 1);
    let (result, after) = world.run(&transaction, &world.accounts);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(after, world.accounts);
}

/// A `Passthrough` needs an earlier `Advance` that lists its account.
#[test]
fn passthrough_without_its_account_in_an_advance_is_rejected() {
    let world = World::new();
    let bob = ed25519_pubkey(&world.bob);
    let take_from_bob = world.withdraw(&ED25519, &bob, 2_000_000_000);
    let mut transaction = sign_advance_instructions_ed25519(
        &world.alice,
        &NONCE,
        &[],
        std::slice::from_ref(&take_from_bob),
        None,
        None,
    );
    transaction.push(take_from_bob);
    assert_eq!(
        world.run(&transaction, &world.accounts).0,
        TransactionProgramResult::Failure(2, VectorError::NotAdvanced.into())
    );
}

/// One expiry covers the transaction: re-signing one signer for a later slot
/// and keeping the other's old `Verify` fails, whichever signer is stale.
/// Neither can stretch the other's window.
#[test]
fn no_signer_can_extend_the_expiry_alone() {
    let world = World::new();
    let (short, ..) = world.alice_and_bob_until(5);
    let (long, ..) = world.alice_and_bob_until(100);

    // One signer's `Verify` is for slot 5, the other's for slot 100, under
    // either `Advance`.
    for (transaction, stale) in [(&short, &long), (&long, &short)] {
        for verify in 0..2 {
            let mut mixed = transaction.clone();
            mixed[verify] = stale[verify].clone();
            let (result, after) = world.run(&mixed, &world.accounts);
            assert_eq!(
                result,
                TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
            );
            assert_eq!(after, world.accounts);
        }
    }
}
