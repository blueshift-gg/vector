//! Signers of different verifiers in one `Advance`: each `Verify` runs in a
//! program of its own, and all of them name the one message.

use ed25519_dalek::Signer as _;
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
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_passthrough_instruction,
    create_withdraw_instruction, find_vector_pda, signed, AdvanceSigner, PassthroughSigner, Signed,
};

use crate::common::{build_vector_account, mollusk, process_transaction, stored, NONCE};
use crate::keys::{
    ed25519_pubkey, falcon512_identity, ED25519, FALCON512, FALCON512_SIGNATURE_LEN, MLDSA44,
};

type Accounts = Vec<(Address, Account)>;

const FUNDS: u64 = 10_000_000_000;

/// The account of a new ML-DSA-44 key.
struct World {
    mollusk: Mollusk,
    sk: ml_dsa_44::PrivateKey,
    identity: Vec<u8>,
    vector: Address,
    account: Account,
}

impl World {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
        let identity = pk.into_bytes().to_vec();
        let stored = stored(&MLDSA44, &identity);
        Self {
            mollusk,
            sk,
            vector: find_vector_pda(&MLDSA44, &identity).0,
            account: build_vector_account(NONCE, &MLDSA44, &identity, FUNDS, &stored),
            identity,
        }
    }
}

/// A new Falcon-512 key, and the identity of its account.
fn falcon512_keypair() -> (falcon512::SecretKey, Vec<u8>) {
    let (pk, sk) = falcon512::keypair();
    let identity = falcon512_identity(pk.as_bytes().try_into().unwrap());
    (sk, identity.to_vec())
}

/// Signs, and pads the signature with zeros to the length a `Verify` takes.
fn falcon512_sign(message: &[u8; 32], sk: &falcon512::SecretKey) -> Vec<u8> {
    let mut signature = falcon512::detached_sign(&signed(message), sk)
        .as_bytes()
        .to_vec();
    signature.resize(FALCON512_SIGNATURE_LEN, 0);
    signature
}

/// The account and an Ed25519 account sign one `Advance`, and one
/// `Passthrough` withdraws from both. Returns the accounts, the transaction
/// `[ML-DSA-44 Verify, Ed25519 Verify, Advance, Passthrough]`, and its
/// message.
fn with_ed25519(world: &World) -> (Accounts, Vec<Instruction>, [u8; 32]) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let ed25519 = ed25519_pubkey(&key);
    let (ed25519_vector, _) = find_vector_pda(&ED25519, &ed25519);
    let receiver = Address::new_unique();
    let mut mldsa44 = world.account.clone();
    mldsa44.lamports += FUNDS;
    let accounts = vec![
        (world.vector, mldsa44),
        (
            ed25519_vector,
            build_vector_account(NONCE, &ED25519, &ed25519, FUNDS, &ed25519),
        ),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];

    let signers = [
        AdvanceSigner::new(&MLDSA44, &world.identity),
        AdvanceSigner::new(&ED25519, &ed25519),
    ];
    let passthrough = create_passthrough_instruction(
        &[
            PassthroughSigner::vector(&MLDSA44, &world.identity),
            PassthroughSigner::vector(&ED25519, &ed25519),
        ],
        &[
            create_withdraw_instruction(
                &find_vector_pda(&MLDSA44, &world.identity).0,
                &receiver,
                1_000_000_000,
            ),
            create_withdraw_instruction(
                &find_vector_pda(&ED25519, &ed25519).0,
                &receiver,
                2_000_000_000,
            ),
        ],
    );
    let message = advance_message(
        &signers.map(|signer| (signer, NONCE)),
        &[],
        core::slice::from_ref(&passthrough),
        None,
        None,
    );
    let mldsa44_signature = world.sk.try_sign(&signed(&message), &[]).unwrap();
    let ed25519_signature = key.sign(&signed(&message)).to_bytes();
    let mut transaction = create_advance_instructions(
        &message,
        &[
            (signers[0], &mldsa44_signature),
            (signers[1], &ed25519_signature),
        ],
        None,
    );
    transaction.push(passthrough);
    (accounts, transaction, message)
}

/// Two schemes, two verifier programs, one `Advance`: each `Verify` names
/// the same message, each key signed it, and each account moves to it.
#[test]
fn mldsa44_and_ed25519_sign_one_advance() {
    let world = World::new();
    let (accounts, transaction, message) = with_ed25519(&world);
    assert_eq!(transaction[0].accounts[1], transaction[1].accounts[1]);

    let transaction: Vec<_> = transaction.iter().collect();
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
    assert_eq!(transaction[0].accounts[1].pubkey.to_bytes(), message);
    assert_eq!(mldsa44.1.data[..32], message);
    assert_eq!(ed25519.1.data[..32], message);
    assert_eq!(mldsa44.1.lamports, accounts[0].1.lamports - 1_000_000_000);
    assert_eq!(ed25519.1.lamports, FUNDS - 2_000_000_000);
    assert_eq!(receiver.1.lamports, 1_000_000 + 3_000_000_000);

    // Both nonces moved: both signatures still verify, over a message of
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
        let transaction: Vec<_> = transaction.iter().collect();
        let result = process_transaction(&world.mollusk, &transaction, &accounts, &[]);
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
    let (bob, bob_identity) = falcon512_keypair();
    let (carol, carol_identity) = falcon512_keypair();

    let signers = [
        AdvanceSigner::new(&ED25519, &alice_identity),
        AdvanceSigner::new(&FALCON512, &bob_identity),
        AdvanceSigner::new(&FALCON512, &carol_identity),
    ];
    let accounts: Vec<(Address, Account)> = signers
        .iter()
        .map(|signer| {
            (
                find_vector_pda(signer.verifier, signer.identity).0,
                build_vector_account(
                    NONCE,
                    signer.verifier,
                    signer.identity,
                    10_000_000,
                    signer.identity,
                ),
            )
        })
        .collect();

    let message = advance_message(&signers.map(|s| (s, NONCE)), &[], &[], None, None);
    let signatures = [
        alice.sign(&signed(&message)).to_bytes().to_vec(),
        falcon512_sign(&message, &bob),
        falcon512_sign(&message, &carol),
    ];
    let with_signatures: Vec<Signed> = signers
        .iter()
        .zip(&signatures)
        .map(|(&signer, signature)| (signer, &signature[..]))
        .collect();
    let [alices, bobs, carols, advance] =
        &create_advance_instructions(&message, &with_signatures, None)[..]
    else {
        panic!("one Verify for each signer, then the advance");
    };

    let mut checks = vec![Check::success()];
    // Every account moves to the one message.
    checks.extend(
        accounts
            .iter()
            .map(|(vector, _)| Check::account(vector).data_slice(0, &message).build()),
    );
    process_transaction(
        &mollusk,
        &[alices, bobs, carols, advance],
        &accounts,
        &checks,
    );

    // Bob's and Carol's the other way around: both still verify, and
    // neither is in its place.
    let result = process_transaction(&mollusk, &[alices, carols, bobs, advance], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(3, ProgramError::MissingRequiredSignature)
    );
}
