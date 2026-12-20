//! An account migrates to another key, of any verifier: `Migrate`, which
//! names it by its hash, then `Initialize` of it until it is complete. The
//! address stays, and only the new key acts.

use crate::keys::Owner;
use crate::rotation::fill;
use ed25519_dalek::SigningKey;
use fips204::{
    ml_dsa_44,
    traits::{SerDes, Signer},
};
use k256::ecdsa::{Signature as Secp256k1Signature, SigningKey as Secp256k1SigningKey};
use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program},
    result::types::TransactionProgramResult::{self, Failure, Success},
    Mollusk,
};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as _};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use vector_signer::{
    create_close_instruction, create_withdraw_instruction, execute, signed, signed_hash, Options,
    VectorAccount, VectorError,
};
use vector_testing::{outer_signer, AnyKey, NEVER_EXPIRES};

use crate::common::{at, build_vector_account, process_transaction, stored, with_state_len, NONCE};
use crate::keys::{
    any_key, ed25519, ed25519_pubkey, eip191_envelope_hash, eip191_eth_address, falcon512_identity,
    secp256k1_compressed_pubkey, signature_len, xmss, ED25519, EIP191, FALCON512, MLDSA44,
    MLDSA44_IDENTITY_LEN, MLDSA44_PUBLIC_KEY_LEN, SECP256K1, XMSS,
};
use crate::schemes::SCHEMES;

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

/// A new key of `verifier`, from `seed`, and what signs with it. An XMSS
/// key signs once here.
fn owner(verifier: Address, seed: u8) -> Owner<'static> {
    let mut state = u64::from(seed);
    match verifier {
        ED25519 => ed25519(&SigningKey::from_bytes(&[seed; 32])),
        MLDSA44 => mldsa44(seed),
        FALCON512 => {
            let (public, secret) = falcon512::keypair();
            let identity = falcon512_identity(public.as_bytes().try_into().unwrap());
            Owner::new(any_key(FALCON512, &identity), move |digest| {
                let mut signature = falcon512::detached_sign(&signed(digest), &secret)
                    .as_bytes()
                    .to_vec();
                signature.resize(signature_len(&FALCON512), 0);
                Ok(signature)
            })
        }
        SECP256K1 => {
            let key = Secp256k1SigningKey::from_slice(&[seed; 32]).unwrap();
            let identity = secp256k1_compressed_pubkey(&key);
            Owner::new(any_key(SECP256K1, &identity), move |digest| {
                let signature: Secp256k1Signature =
                    k256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(
                        &key,
                        &signed_hash(digest),
                    )?;
                Ok(signature.to_bytes().to_vec())
            })
        }
        EIP191 => {
            let key = Secp256k1SigningKey::from_slice(&[seed; 32]).unwrap();
            let identity = eip191_eth_address(&key);
            Owner::new(any_key(EIP191, &identity), move |digest| {
                let (signature, recovery) =
                    key.sign_prehash_recoverable(&eip191_envelope_hash(digest))?;
                Ok([&signature.to_bytes()[..], &[recovery.to_byte()]].concat())
            })
        }
        XMSS => {
            let key = solana_xmss::hazmat::SecretKey::generate(fill(&mut state)).unwrap();
            xmss(&key.verifying_key().to_bytes(), 0, move |digest| {
                Ok(key
                    .sign_at(0, digest, fill(&mut state))?
                    .as_bytes()
                    .to_vec())
            })
        }
        _ => unreachable!("no verifier of these tests"),
    }
}

/// `owner`'s key, at the account at `vector`, which migrates to it.
fn at_vector(mut owner: Owner<'_>, vector: Address) -> Owner<'_> {
    owner.account = vector_signer::Account::from_address(vector, owner.account.key().clone());
    owner
}

/// The account of a key at [`NONCE`], and what a migration needs.
struct World {
    mollusk: Mollusk,
    payer: Address,
    receiver: Address,
    vector: Address,
    accounts: Vec<(Address, Account)>,
}

impl World {
    fn new(key: &SigningKey) -> Self {
        Self::of(&ed25519(key), 5_000_000)
    }

    /// The account of `owner`'s key, holding `lamports`.
    fn of(owner: &Owner, lamports: u64) -> Self {
        let mut mollusk = at(5);
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let [payer, receiver] = [outer_signer(), Address::new_unique()];
        let key = owner.account.key();
        let vector = owner.account.address();
        let account = with_state_len(
            build_vector_account(
                NONCE,
                &key.verifier,
                &key.identity,
                lamports,
                &stored(at(5), &owner.account),
            ),
            key.state_len,
        );
        let mut accounts = vec![
            (vector, account),
            (payer, Account::new(FUNDS, 0, &Address::default())),
            (receiver, Account::new(FUNDS, 0, &Address::default())),
            keyed_account_for_system_program(),
        ];
        for (_, verifier) in SCHEMES {
            accounts.push((verifier, create_program_account_loader_v3(&verifier)));
        }
        Self {
            mollusk,
            payer,
            receiver,
            vector,
            accounts,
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
            ..NEVER_EXPIRES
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
        let migrate = to.account.migrate(&self.payer, to.account.key()).unwrap();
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

    let calls = new
        .account
        .migrate(&world.payer, new.account.key())
        .unwrap();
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
        .unwrap()
        .remove(0);
    unsigned.accounts[0].is_signer = false;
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

/// A key its verifier cannot expand fails the whole transaction that names
/// and gives it, so the account keeps the key it had. So does one that
/// carries more than the key.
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
            Failure(3, ProgramError::InvalidAccountData)
        );
    }
    assert_eq!(world.accounts, accounts);
}

/// The account takes a verifier that can be called: not the zero address,
/// which an account of zeros names, nor an account that is not a program.
/// Either would leave it with no key that ever completes.
#[test]
fn a_migration_to_no_program_is_refused() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut world = World::new(&key);
    let accounts = world.accounts.clone();
    let new = at_vector(mldsa44(2), world.vector);
    for verifier in [Address::default(), world.receiver] {
        let mut migrate = new
            .account
            .migrate(&world.payer, new.account.key())
            .unwrap()
            .remove(0);
        migrate.accounts[1].pubkey = verifier;
        let migrate = world.run(&mut ed25519(&key), &[migrate], &[]);
        assert_eq!(
            world.send(&migrate),
            Failure(2, ProgramError::IncorrectProgramId)
        );
        assert_eq!(world.accounts, accounts);
    }
}

/// An EIP-191 identity is 20 bytes, less than the 32-byte hash `Migrate`
/// stores in its place. The account was funded to its rent exactly, and
/// `Migrate` tops up the rent for its new length from the payer, so it
/// lands alone, and the `Initialize` later.
#[test]
fn a_short_identity_funded_at_its_rent_migrates_alone() {
    let mut old = owner(EIP191, 1);
    let rent = (at(5).sysvars.rent).minimum_balance(HEADER + old.account.key().identity.len());
    let mut world = World::of(&old, rent);
    let new = at_vector(owner(ED25519, 2), world.vector);
    let calls = new
        .account
        .migrate(&world.payer, new.account.key())
        .unwrap();
    let migrate = world.run(&mut old, &calls[..1], &[]);
    assert_eq!(world.send(&migrate), Success);
    let account = world.account();
    assert_eq!(account.data.len(), HEADER + 32);
    assert_eq!(
        account.lamports,
        (world.mollusk.sysvars.rent).minimum_balance(HEADER + 32)
    );
    assert_eq!(world.send(&calls[1..]), Success);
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
    let back = world.migrate(&mut new, &at_vector(ed25519(&key), world.vector));
    assert_eq!(
        world.send(&back),
        Failure(2, VectorError::FreshVector.into())
    );
    world.mollusk.warp_to_slot(6);
    assert_eq!(world.send(&back), Success);
    assert_eq!(world.account().data[HEADER..], ed25519_pubkey(&key));

    // It shrank, and its key withdraws the rent it no longer needs.
    let kept = (world.mollusk.sysvars.rent).minimum_balance(HEADER + ed25519_pubkey(&key).len());
    let spare = create_withdraw_instruction(
        &world.vector,
        &world.receiver,
        world.account().lamports - kept,
    );
    let spare = world.run(&mut old, &[spare], &[]);
    assert_eq!(world.send(&spare), Success);
    assert_eq!(world.account().lamports, kept);
    world.accounts[0].1.lamports += 1;
    for replay in [&before, &there, &back] {
        assert!(matches!(world.send(replay), Failure(..)));
    }
    let withdraw = world.withdraw(&mut old);
    assert_eq!(world.send(&withdraw), Success);
}

/// Anyone can send the `Initialize` that finishes a migration, so it takes
/// only the key the account is committed to: another key, another verifier
/// or another `state_len` is refused, and the account keeps its commitment.
/// The committed key then lands, and sent again changes nothing.
#[test]
fn a_committed_account_takes_only_the_key_it_is_committed_to() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut world = World::new(&key);
    let mut new = at_vector(owner(ED25519, 2), world.vector);
    let calls = new
        .account
        .migrate(&world.payer, new.account.key())
        .unwrap();
    let [_, initialize] = &calls[..] else {
        panic!("an Ed25519 key takes one Initialize");
    };
    let migrate = world.run(&mut ed25519(&key), &calls[..1], &[]);
    assert_eq!(world.send(&migrate), Success);
    let committed = world.accounts.clone();

    let mut other_key = initialize.clone();
    *other_key.data.last_mut().unwrap() ^= 1;
    let mut other_state_len = initialize.clone();
    other_state_len.data[1] ^= 1;
    let mut other_verifier = initialize.clone();
    other_verifier.accounts[3].pubkey = EIP191;
    for (initialize, error) in [
        (other_key, ProgramError::InvalidInstructionData),
        (other_state_len, ProgramError::InvalidInstructionData),
        (other_verifier, ProgramError::IncorrectProgramId),
    ] {
        assert_eq!(world.send(&[initialize]), Failure(0, error));
        assert_eq!(world.accounts, committed);
    }

    assert_eq!(world.send(std::slice::from_ref(initialize)), Success);
    let complete = world.accounts.clone();
    assert_eq!(world.send(std::slice::from_ref(initialize)), Success);
    assert_eq!(world.accounts, complete);
    let withdraw = world.withdraw(&mut new);
    world.accounts[0].1.lamports += 1;
    assert_eq!(world.send(&withdraw), Success);
}

/// While an account holds a commitment, nothing acts for it: what its old
/// key signed before the `Migrate` landed, a `Withdraw`, a `Close` or another
/// `Migrate`, is refused, and the account keeps its commitment. Its verifier
/// refuses first, as the identity is no longer the old key; behind it,
/// `Advance` refuses an account with no nonce (see
/// `advance_refuses_an_account_holding_a_commitment`).
#[test]
fn a_committed_account_acts_for_no_one() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let mut world = World::new(&key);
    let mut old = ed25519(&key);
    let new = at_vector(owner(ED25519, 2), world.vector);
    let elsewhere = at_vector(owner(EIP191, 3), world.vector);
    let calls = new
        .account
        .migrate(&world.payer, new.account.key())
        .unwrap();
    let migrate = world.run(&mut old, &calls[..1], &[]);

    // Signed at the account's nonce, before the `Migrate` lands.
    let withdraw = world.withdraw(&mut old);
    let close = create_close_instruction(&world.vector, &world.receiver);
    let close = world.run(&mut old, &[close], &[]);
    let again = elsewhere
        .account
        .migrate(&world.payer, elsewhere.account.key())
        .unwrap();
    let again = world.run(&mut old, &again[..1], &[]);

    assert_eq!(world.send(&migrate), Success);
    let committed = world.accounts.clone();
    for (name, transaction) in [("withdraw", withdraw), ("close", close), ("migrate", again)] {
        assert_eq!(
            world.send(&transaction),
            Failure(0, ProgramError::MissingRequiredSignature),
            "{name}"
        );
        assert_eq!(world.accounts, committed, "{name}");
    }
}

/// `Migrate` leaves the account holding only its commitment to the next key,
/// whatever it held before: an ML-DSA-44 identity, about 10 KiB expanded,
/// shrinks to the 32-byte hash. The `Initialize` that gives the key then
/// sizes it to that key.
#[test]
fn a_migration_truncates_the_account_to_its_commitment() {
    use sha2::{Digest, Sha256};

    let mut old = mldsa44(1);
    let mut world = World::of(&old, 1_000_000_000);
    assert!(world.account().data.len() > HEADER + 1_312);
    let new = at_vector(owner(ED25519, 2), world.vector);
    let key = new.account.key().identity.clone();
    let calls = new
        .account
        .migrate(&world.payer, new.account.key())
        .unwrap();

    let migrate = world.run(&mut old, &calls[..1], &[]);
    assert_eq!(world.send(&migrate), Success);
    let data = &world.account().data;
    let commitment = Sha256::digest([ED25519.as_ref(), &key].concat());
    assert_eq!(data.len(), HEADER + 32);
    assert_eq!(data[HEADER..], commitment[..]);
    let header = VectorAccount::load_unchecked(data).unwrap();
    assert!(header.has_commitment());
    assert_eq!(header.nonce, [0; 32]);
    assert_eq!(header.state_len(), 0);
    assert_eq!(header.verifier, ED25519);

    for initialize in &calls[1..] {
        assert_eq!(world.send(std::slice::from_ref(initialize)), Success);
    }
    let data = &world.account().data;
    assert_eq!(data.len(), HEADER + key.len());
    assert_eq!(data[HEADER..], key[..]);
    assert!(!VectorAccount::load_unchecked(data)
        .unwrap()
        .has_commitment());
}

/// Every key migrates to every key, ML-DSA-44 to ML-DSA-44 too: the
/// `Migrate` that the current key signs fits in a transaction, and the new
/// key's `Initialize` follow, each in its own. Then the account holds what a
/// new account of the new key would, and that key acts for it.
#[test]
fn every_key_migrates_to_every_key() {
    for (i, (from, from_verifier)) in SCHEMES.into_iter().enumerate() {
        for (j, (to, to_verifier)) in SCHEMES.into_iter().enumerate() {
            let mut old = owner(from_verifier, 1 + i as u8);
            let mut world = World::of(&old, 1_000_000_000);
            let mut new = at_vector(owner(to_verifier, 10 + j as u8), world.vector);
            let calls = new
                .account
                .migrate(&world.payer, new.account.key())
                .unwrap();

            let migrate = world.run(&mut old, &calls[..1], &[]);
            assert_eq!(world.send(&migrate), Success, "{from} to {to}");
            for initialize in &calls[1..] {
                assert_eq!(world.nonce(), [0; 32], "{from} to {to}");
                let sent = world.send(std::slice::from_ref(initialize));
                assert_eq!(sent, Success, "{from} to {to}");
            }
            let fresh = vector_signer::Account::new(new.account.key().clone());
            let fresh = stored(at(5), &fresh);
            assert_eq!(world.account().data[HEADER..], fresh, "{from} to {to}");

            let withdraw = world.withdraw(&mut new);
            world.accounts[0].1.lamports += 1;
            assert_eq!(world.send(&withdraw), Success, "{from} to {to}");
        }
    }
}
