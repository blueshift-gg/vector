//! Signers of different verifiers in one `Advance`: each `Verify` runs in a
//! program of its own, and all of them name the one digest.

use crate::keys::Owner;
use fips204::{
    ml_dsa_44,
    traits::{SerDes, Signer as _},
};
use mollusk_svm::{
    result::{types::TransactionProgramResult, Check},
    Mollusk,
};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as _};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use vector_signer::{create_withdraw_instruction, execute, signed};
use vector_testing::{outer_signer, AnyKey, NEVER_EXPIRES};

use crate::common::{advance, build_vector_account, mollusk, process_transaction, stored, NONCE};
use crate::keys::{
    ed25519, ed25519_pubkey, falcon512_identity, signature_len, ED25519, FALCON512,
    FALCON512_SIGNATURE_LEN, MLDSA44, MLDSA44_IDENTITY_LEN,
};

type Accounts = Vec<(Address, Account)>;

const FUNDS: u64 = 10_000_000_000;

/// The account of a new ML-DSA-44 key.
struct World {
    mollusk: Mollusk,
    sk: ml_dsa_44::PrivateKey,
    identity: Vec<u8>,
    account: Account,
}

impl World {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
        let identity = pk.into_bytes().to_vec();
        let mut world = Self {
            mollusk,
            sk,
            identity,
            account: Account::default(),
        };
        let stored = stored(crate::common::mollusk(), &world.signer().account);
        world.account = build_vector_account(NONCE, &MLDSA44, &world.identity, FUNDS, &stored);
        world
    }

    fn signer(&self) -> Owner<'_> {
        let key = AnyKey {
            identity_len: MLDSA44_IDENTITY_LEN,
            ..AnyKey::new(MLDSA44, &self.identity, signature_len(&MLDSA44))
        };
        Owner::new(key, |digest| {
            Ok(self.sk.try_sign(&signed(digest), &[]).unwrap().to_vec())
        })
    }
}

/// A new Falcon-512 key and its identity. It pads a signature with zeros to
/// the length a `Verify` takes.
fn falcon512_signer() -> (Owner<'static>, Vec<u8>) {
    let (pk, sk) = falcon512::keypair();
    let identity = falcon512_identity(pk.as_bytes().try_into().unwrap()).to_vec();
    let signer = Owner::new(
        AnyKey::new(FALCON512, &identity, FALCON512_SIGNATURE_LEN),
        move |digest| {
            let mut signature = falcon512::detached_sign(&signed(digest), &sk)
                .as_bytes()
                .to_vec();
            signature.resize(FALCON512_SIGNATURE_LEN, 0);
            Ok(signature)
        },
    );
    (signer, identity)
}

/// The account and an Ed25519 account sign one `Advance`, and one
/// `Passthrough` withdraws from both. Returns the accounts, the transaction
/// `[ML-DSA-44 Verify, Ed25519 Verify, Advance, Passthrough]`, and its
/// digest.
fn with_ed25519(world: &World) -> (Accounts, Vec<Instruction>, [u8; 32]) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let identity = ed25519_pubkey(&key);
    let (mut one, mut two) = (world.signer(), ed25519(&key));
    let receiver = Address::new_unique();
    let mut mldsa44 = world.account.clone();
    mldsa44.lamports += FUNDS;
    let accounts = vec![
        (one.account.address(), mldsa44),
        (
            two.account.address(),
            build_vector_account(NONCE, &ED25519, &identity, FUNDS, &identity),
        ),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];

    let withdraws = [
        create_withdraw_instruction(&one.account.address(), &receiver, 1_000_000_000),
        create_withdraw_instruction(&two.account.address(), &receiver, 2_000_000_000),
    ];
    let executed = execute(
        &mut [one.at(NONCE), two.at(NONCE)],
        &outer_signer(),
        &withdraws,
        &NEVER_EXPIRES,
    )
    .unwrap();
    (accounts, executed.instructions, executed.digest)
}

/// Two schemes, two verifier programs, one `Advance`: each `Verify` names
/// the same digest, each key signed it, and each account moves to it.
#[test]
fn mldsa44_and_ed25519_sign_one_advance() {
    let world = World::new();
    let (accounts, transaction, digest) = with_ed25519(&world);
    assert_eq!(transaction[0].accounts[1], transaction[1].accounts[1]);

    let landed = process_transaction(&world.mollusk, &transaction, &accounts, &[]);
    assert_eq!(landed.program_result, TransactionProgramResult::Success);
    println!(
        "mldsa44 and ed25519 advance, two withdraws: {} CUs",
        landed.compute_units_consumed
    );
    for (before, after) in accounts.iter().zip(&landed.resulting_accounts) {
        assert_eq!(before.0, after.0);
    }
    let [mldsa44, ed25519, receiver] = &landed.resulting_accounts[..] else {
        panic!("three accounts");
    };
    assert_eq!(transaction[0].accounts[1].pubkey.to_bytes(), digest);
    assert_eq!(mldsa44.1.data[..32], digest);
    assert_eq!(ed25519.1.data[..32], digest);
    assert_eq!(mldsa44.1.lamports, accounts[0].1.lamports - 1_000_000_000);
    assert_eq!(ed25519.1.lamports, FUNDS - 2_000_000_000);
    assert_eq!(receiver.1.lamports, 1_000_000 + 3_000_000_000);

    // Both nonces moved: both signatures still verify, over a digest of
    // the old ones, and the `Advance` refuses it.
    let replayed = process_transaction(
        &world.mollusk,
        &transaction,
        &landed.resulting_accounts,
        &[],
    );
    assert_eq!(
        replayed.program_result,
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(replayed.resulting_accounts, landed.resulting_accounts);
}

/// One signature does not stand in for the other: with either one wrong,
/// the two `Verify`s in the other order, or one missing, nothing moves.
#[test]
fn advance_with_mldsa44_and_ed25519_needs_both_signatures() {
    let world = World::new();
    let (accounts, transaction, _) = with_ed25519(&world);
    let refused = |transaction: &[Instruction], at: usize| {
        let result = process_transaction(&world.mollusk, transaction, &accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(at, ProgramError::MissingRequiredSignature)
        );
        assert_eq!(result.resulting_accounts, accounts);
    };

    // Each verifier refuses a signature that is not its key's.
    let mut wrong_mldsa44 = transaction.clone();
    wrong_mldsa44[0].data[1 + 32] ^= 1;
    refused(&wrong_mldsa44, 0);
    let mut wrong_ed25519 = transaction.clone();
    *wrong_ed25519[1].data.last_mut().unwrap() ^= 1;
    refused(&wrong_ed25519, 1);

    // Both `Verify`s pass: the `Advance` takes each in its signer's place.
    let mut swapped = transaction.clone();
    swapped.swap(0, 1);
    refused(&swapped, 2);

    // The `Advance`, now the second instruction, lists two signers.
    let mut without_ed25519 = transaction.clone();
    without_ed25519.remove(1);
    refused(&without_ed25519, 1);
}

/// An Ed25519 signer, then two Falcon-512 ones: the `Verify`s come before
/// the `Advance` in the signers' order, each of its own verifier.
#[test]
fn advance_with_other_signers_takes_each_verify_in_its_place() {
    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    let alice = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let alice_identity = ed25519_pubkey(&alice).to_vec();
    let mut alice = ed25519(&alice);
    let (mut bob, bob_identity) = falcon512_signer();
    let (mut carol, carol_identity) = falcon512_signer();

    let accounts = [
        (alice.account.address(), ED25519, alice_identity),
        (bob.account.address(), FALCON512, bob_identity),
        (carol.account.address(), FALCON512, carol_identity),
    ]
    .map(|(vector, verifier, identity)| {
        (
            vector,
            build_vector_account(NONCE, &verifier, &identity, 10_000_000, &identity),
        )
    });

    let executed = advance(&mut [alice.at(NONCE), bob.at(NONCE), carol.at(NONCE)], &[]);
    let digest = executed.digest;
    let [alices, bobs, carols, advance] = &executed.instructions[..] else {
        panic!("one Verify for each signer, then the advance");
    };

    let mut checks = vec![Check::success()];
    // Every account moves to the one digest.
    checks.extend(
        accounts
            .iter()
            .map(|(vector, _)| Check::account(vector).data_slice(0, &digest).build()),
    );
    process_transaction(
        &mollusk,
        [alices, bobs, carols, advance],
        &accounts,
        &checks,
    );

    // Bob's and Carol's the other way around: both still verify, and
    // neither is in its place.
    let result = process_transaction(&mollusk, [alices, carols, bobs, advance], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(3, ProgramError::MissingRequiredSignature)
    );
}
