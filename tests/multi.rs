//! Several signers in one `Advance`. Each signs the same digest: the
//! transaction without the `Verify`s, which hold the signatures.

use ed25519_dalek::SigningKey;
use mollusk_svm::{result::types::TransactionProgramResult, Mollusk};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use vector_signer::{
    create_withdraw_instruction, execute, find_vector_pda, Options, VectorError, VectorSigner,
};

use crate::common::{
    advance, build_vector_account, expected_advanced_data, mollusk, passthrough,
    process_transaction, NONCE,
};
use crate::keys::{ed25519, ed25519_pubkey, ED25519};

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
        for (verifier, identity) in [
            (&ED25519, ed25519_pubkey(&alice).to_vec()),
            (&ED25519, ed25519_pubkey(&bob).to_vec()),
        ] {
            let (vector, _) = find_vector_pda(verifier, &identity);
            accounts.push((
                vector,
                build_vector_account(NONCE, verifier, &identity, FUNDS, &identity),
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
    fn withdraw(&self, mut signer: VectorSigner, lamports: u64) -> Instruction {
        let withdraw = create_withdraw_instruction(&signer.address(), &self.receiver, lamports);
        passthrough(&[signer.at(NONCE)], &[withdraw])
    }

    /// Alice and Bob sign one `Advance`; each then withdraws from their own
    /// account. Returns the transaction, `[Alice's Verify, Bob's Verify,
    /// Advance, withdraw, withdraw]`, and its digest.
    fn alice_and_bob(&self) -> (Vec<Instruction>, [u8; 32]) {
        self.alice_and_bob_until(u64::MAX)
    }

    /// [`Self::alice_and_bob`], good through slot `valid_until`.
    fn alice_and_bob_until(&self, valid_until: u64) -> (Vec<Instruction>, [u8; 32]) {
        let (mut alice, mut bob) = (ed25519(&self.alice), ed25519(&self.bob));
        let after = [
            self.withdraw(ed25519(&self.alice), 1_000_000_000),
            self.withdraw(ed25519(&self.bob), 2_000_000_000),
        ];
        let options = Options {
            after: &after,
            valid_until: Some(valid_until),
            ..Options::default()
        };
        let signers = &mut [alice.at(NONCE), bob.at(NONCE)];
        let executed = execute(signers, &Address::new_unique(), &[], &options).unwrap();
        (executed.instructions, executed.next_nonce)
    }

    fn run(
        &self,
        transaction: &[Instruction],
        accounts: &[(Address, Account)],
    ) -> (TransactionProgramResult, Vec<(Address, Account)>) {
        let result = process_transaction(&self.mollusk, transaction, accounts, &[]);
        (result.program_result, result.resulting_accounts)
    }

    /// A changed transaction must fail and leave every account as it was.
    fn assert_rejected(&self, transaction: &[Instruction], what: &str) {
        // An address the change introduced still needs an account to load.
        let mut accounts = self.accounts.clone();
        for meta in transaction.iter().flat_map(|ix| &ix.accounts) {
            let known = accounts.iter().any(|(key, _)| *key == meta.pubkey);
            let builtin = [solana_instructions_sysvar::ID, vector_signer::ID];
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
    let (transaction, digest) = world.alice_and_bob();
    let (result, after) = world.run(&transaction, &world.accounts);
    assert_eq!(result, TransactionProgramResult::Success);

    let account = |key: &Address| &after.iter().find(|(k, _)| k == key).unwrap().1;
    let alice = ed25519_pubkey(&world.alice);
    let bob = ed25519_pubkey(&world.bob);
    let (alice_vector, _) = find_vector_pda(&ED25519, &alice);
    let (bob_vector, _) = find_vector_pda(&ED25519, &bob);
    // Both accounts' next nonce is the one digest both signed.
    assert_eq!(
        account(&alice_vector).data,
        expected_advanced_data(digest, &ED25519, &alice, &alice)
    );
    assert_eq!(
        account(&bob_vector).data,
        expected_advanced_data(digest, &ED25519, &bob, &bob)
    );
    assert_eq!(account(&alice_vector).lamports, FUNDS - 1_000_000_000);
    assert_eq!(account(&bob_vector).lamports, FUNDS - 2_000_000_000);
    assert_eq!(account(&world.receiver).lamports, 1_000_000 + 3_000_000_000);

    // Both nonces moved, so the same transaction cannot land twice: the
    // signatures are over a digest of the nonces the accounts held.
    let (replay, _) = world.run(&transaction, &after);
    assert_eq!(
        replay,
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
}

/// The digest takes in every signer's nonce. Once Alice's moves, in a
/// transaction of her own, the one she and Bob signed is void for both:
/// Bob's nonce has not moved, and his signature is over a digest that is
/// no longer this transaction's.
#[test]
fn one_signers_nonce_moving_voids_the_transaction_for_every_signer() {
    let world = World::new();
    let (transaction, _) = world.alice_and_bob();
    let alone = advance(&mut [ed25519(&world.alice).at(NONCE)], &[]).instructions;
    let (result, moved) = world.run(&alone, &world.accounts);
    assert_eq!(result, TransactionProgramResult::Success);

    let (result, after) = world.run(&transaction, &moved);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(after, moved);
}

/// The digest covers the whole instructions sysvar but, in each `Verify`,
/// the digest's address and the signature; a `Verify` is on that digest and
/// its signer's account, and its signature only verifies as it is. So no
/// single change to the transaction survives.
#[test]
fn every_change_to_the_transaction_is_rejected() {
    let world = World::new();
    let (transaction, ..) = world.alice_and_bob();
    let stranger = Address::new_unique();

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
            if ![solana_instructions_sysvar::ID, vector_signer::ID].contains(&key) {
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
                world.assert_rejected(&changed, &what);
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
    // Any instruction signed by Alice's account, made into the `Advance`.
    let mut outer = world.withdraw(ed25519(&world.alice), 1);
    let called = &transaction[ADVANCE];
    outer.accounts.truncate(2);
    outer
        .accounts
        .push(AccountMeta::new_readonly(called.program_id, false));
    outer.accounts.extend(called.accounts.iter().cloned());
    outer.data.truncate(4);
    outer.data.push(called.accounts.len() as u8);
    // No account of the `Advance` signs.
    outer.data.extend_from_slice(&0u64.to_le_bytes());
    outer
        .data
        .extend_from_slice(&(called.data.len() as u16).to_le_bytes());
    outer.data.extend_from_slice(&called.data);
    let by_cpi = advance(&mut [ed25519(&world.alice).at(NONCE)], &[outer]).instructions;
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
    let take_from_bob = world.withdraw(ed25519(&world.bob), 2_000_000_000);
    let mut alice = ed25519(&world.alice);
    let transaction = advance(&mut [alice.at(NONCE)], &[take_from_bob]).instructions;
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
