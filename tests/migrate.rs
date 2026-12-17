//! An account migrates to another key, of any verifier: `Migrate`, and
//! `Initialize` until it is complete. The address stays, and only the new key
//! acts.

use crate::keys::Owner;
use ed25519_dalek::SigningKey;
use fips204::{
    ml_dsa_44,
    traits::{SerDes, Signer},
};
use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program},
    result::types::TransactionProgramResult::{self, Failure, Success},
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use vector_signer::{
    create_withdraw_instruction, execute, signed, Options, VectorAccount, VectorError,
};
use vector_testing::AnyKey;

use crate::common::{at, build_vector_account, process_transaction, NONCE};
use crate::keys::{
    ed25519, ed25519_pubkey, signature_len, ED25519, MLDSA44, MLDSA44_IDENTITY_LEN,
    MLDSA44_PUBLIC_KEY_LEN,
};

const HEADER: usize = VectorAccount::HEADER_LEN;
const FUNDS: u64 = 10_000_000_000;

fn mldsa44(seed: u8) -> Owner<'static> {
    use fips204::traits::KeyGen;
    let (public_key, key) = ml_dsa_44::KG::keygen_from_seed(&[seed; 32]);
    let identity = public_key.into_bytes();
    let any_key = AnyKey {
        identity_len: MLDSA44_IDENTITY_LEN,
        ..AnyKey::new(MLDSA44, &identity, signature_len(&MLDSA44))
    };
    Owner::new(any_key, move |digest| {
        Ok(key
            .try_sign_with_seed(&[0; 32], &signed(digest), &[])?
            .to_vec())
    })
}

/// `owner`'s key, at the account at `vector`, which migrates to it.
fn at_vector(mut owner: Owner<'_>, vector: Address) -> Owner<'_> {
    owner.account = vector_signer::Account::from_address(vector, owner.account.key().clone());
    owner
}

/// The account of an Ed25519 key at [`NONCE`], and what a migration needs.
struct World {
    mollusk: Mollusk,
    payer: Address,
    receiver: Address,
    vector: Address,
    accounts: Vec<(Address, Account)>,
}

impl World {
    fn new(key: &SigningKey) -> Self {
        let mut mollusk = at(5);
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let [payer, receiver] = [(); 2].map(|()| Address::new_unique());
        let vector = ed25519(key).account.address();
        let identity = ed25519_pubkey(key);
        let account = build_vector_account(NONCE, &ED25519, &identity, 5_000_000, &identity);
        let program = |id| (id, create_program_account_loader_v3(&id));
        Self {
            mollusk,
            payer,
            receiver,
            vector,
            accounts: vec![
                (vector, account),
                (payer, Account::new(FUNDS, 0, &Address::default())),
                (receiver, Account::new(FUNDS, 0, &Address::default())),
                keyed_account_for_system_program(),
                program(ED25519),
                program(MLDSA44),
            ],
        }
    }

    fn account(&self) -> &Account {
        &self.accounts[0].1
    }

    fn nonce(&self) -> [u8; 32] {
        self.account().data[..32].try_into().unwrap()
    }

    /// Send a transaction. One that fails leaves every account as it was.
    fn send(&mut self, instructions: &[Instruction]) -> TransactionProgramResult {
        let result = process_transaction(&self.mollusk, instructions, &self.accounts, &[]);
        if result.program_result == Success {
            self.accounts = result.resulting_accounts;
        }
        result.program_result
    }

    /// `signer` runs `instructions` as the account, then come `after`.
    fn run(
        &self,
        signer: &mut Owner,
        instructions: &[Instruction],
        after: &[Instruction],
    ) -> Vec<Instruction> {
        let options = Options {
            after,
            ..Options::default()
        };
        execute(
            &mut [signer.at(self.nonce())],
            &self.payer,
            instructions,
            &options,
        )
        .unwrap()
        .instructions
    }

    /// `from` migrates the account to `to`, all in one transaction.
    fn migrate(&self, from: &mut Owner, to: &Owner) -> Vec<Instruction> {
        let migrate = to.account.migrate(&self.payer, to.account.key());
        self.run(from, &migrate[..1], &migrate[1..])
    }

    fn withdraw(&self, signer: &mut Owner) -> Vec<Instruction> {
        let withdraw = create_withdraw_instruction(&self.vector, &self.receiver, 1);
        self.run(signer, &[withdraw], &[])
    }
}

/// One transaction: the account keeps its address, seed, bumps and lamports,
/// holds what a new ML-DSA-44 account would, and obeys the new key alone.
#[test]
fn an_ed25519_account_migrates_to_mldsa44_and_keeps_its_address() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut world = World::new(&key);
    let mut old = ed25519(&key);
    let mut new = at_vector(mldsa44(2), world.vector);
    let before = world.account().data.clone();

    let migrate = world.migrate(&mut old, &new);
    let result = process_transaction(&world.mollusk, &migrate, &world.accounts, &[]);
    println!("ed25519 to mldsa44: {} CUs", result.compute_units_consumed);
    assert_eq!(world.send(&migrate), Success);

    let account = world.account();
    let rent = world
        .mollusk
        .sysvars
        .rent
        .minimum_balance(account.data.len());
    assert_eq!(account.lamports, rent.max(5_000_000));
    assert_eq!(account.data[32..64], before[32..64]);
    assert_eq!(account.data[64..96], MLDSA44.to_bytes());
    assert_eq!(account.data[96..104], 5u64.to_le_bytes());
    assert_eq!(account.data[104..106], before[104..106]);
    assert_eq!(
        account.data[106..108],
        (MLDSA44_PUBLIC_KEY_LEN as u16).to_le_bytes()
    );
    let fresh = crate::common::stored(at(5), &mldsa44(2).account);
    assert_eq!(account.data[HEADER..], fresh);

    // The address is the one the old key named, and only the new key acts.
    world.accounts[0].1.lamports += 1;
    let refused = world.withdraw(&mut old);
    assert_eq!(
        world.send(&refused),
        Failure(0, ProgramError::InvalidAccountData)
    );
    let withdraw = world.withdraw(&mut new);
    assert_eq!(world.send(&withdraw), Success);
    assert_eq!(world.account().lamports, rent.max(5_000_000));
}

/// Over several transactions, the account is no one's until the last, and
/// anyone can send the later ones.
#[test]
fn an_account_under_migration_acts_for_no_one_and_anyone_finishes_it() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut world = World::new(&key);
    let mut old = ed25519(&key);
    let mut new = at_vector(mldsa44(2), world.vector);
    let (by_old, by_new) = (world.withdraw(&mut old), world.withdraw(&mut new));

    let calls = new.account.migrate(&world.payer, new.account.key());
    let first = world.run(&mut old, &calls[..1], &[]);
    assert_eq!(world.send(&first), Success);
    for later in &calls[1..] {
        assert_eq!(world.nonce(), [0; 32]);
        for transaction in [&by_old, &by_new, &first] {
            assert!(matches!(world.send(transaction), Failure(..)));
        }
        assert_eq!(world.send(std::slice::from_ref(later)), Success);
    }
    let withdraw = world.withdraw(&mut new);
    world.accounts[0].1.lamports += 1;
    assert_eq!(world.send(&withdraw), Success);
}

/// Only the account's own key migrates it, and never to what was not signed.
#[test]
fn a_migration_without_the_current_keys_signature_is_refused() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut world = World::new(&key);
    let accounts = world.accounts.clone();
    let new = at_vector(mldsa44(2), world.vector);

    // No signature.
    let mut unsigned = new
        .account
        .migrate(&world.payer, new.account.key())
        .remove(0);
    unsigned.accounts[1].is_signer = false;
    assert_eq!(
        world.send(&[unsigned]),
        Failure(0, ProgramError::MissingRequiredSignature)
    );

    // Another key in place of the one the signature covers.
    let mut changed = world.migrate(&mut ed25519(&key), &new);
    *changed[2].data.last_mut().unwrap() ^= 1;
    assert_eq!(
        world.send(&changed),
        Failure(1, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(world.accounts, accounts);
}

/// A key its verifier cannot expand fails the whole transaction, so the
/// account keeps the key it had. So does one that carries more than the key.
#[test]
fn a_migration_to_a_key_of_another_length_leaves_the_account() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut world = World::new(&key);
    let accounts = world.accounts.clone();
    for len in [MLDSA44_PUBLIC_KEY_LEN - 1, MLDSA44_PUBLIC_KEY_LEN + 1] {
        let new = Owner::new(AnyKey::new(MLDSA44, &vec![7; len], 0), |_| unreachable!());
        let new = at_vector(new, world.vector);
        let migrate = world.migrate(&mut ed25519(&key), &new);
        assert_eq!(
            world.send(&migrate),
            Failure(2, ProgramError::InvalidAccountData)
        );
    }
    assert_eq!(world.accounts, accounts);
}

/// A first nonce is made of the slot, so an account that migrated twice in
/// one could be back at its first key and a nonce it held before. It waits,
/// and what the first key signed before it left is refused once it is back.
#[test]
fn an_account_back_at_its_first_key_takes_nothing_signed_before() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut world = World::new(&key);
    let mut old = ed25519(&key);
    let mut new = at_vector(mldsa44(2), world.vector);
    let before = world.withdraw(&mut old);

    let there = world.migrate(&mut old, &new);
    assert_eq!(world.send(&there), Success);
    // It shrinks, and the rent it no longer needs is withdrawn with it.
    let rent = |len| world.mollusk.sysvars.rent.minimum_balance(len);
    let kept = rent(HEADER + ed25519_pubkey(&key).len());
    let spare = world.account().lamports - kept;
    let back = world.run(
        &mut new,
        &[
            old.account
                .migrate(&world.payer, old.account.key())
                .remove(0),
            create_withdraw_instruction(&world.vector, &world.receiver, spare),
        ],
        &[],
    );
    assert_eq!(
        world.send(&back),
        Failure(2, VectorError::FreshVector.into())
    );
    world.mollusk.warp_to_slot(6);
    assert_eq!(world.send(&back), Success);

    assert_eq!(world.account().data[HEADER..], ed25519_pubkey(&key));
    assert_eq!(world.account().lamports, kept);
    world.accounts[0].1.lamports += 1;
    for replay in [&before, &there, &back] {
        assert!(matches!(world.send(replay), Failure(..)));
    }
    let withdraw = world.withdraw(&mut old);
    assert_eq!(world.send(&withdraw), Success);
}
