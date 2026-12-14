//! Full transaction execution: stable PDA, current-key authority and rollback.

use mollusk_svm::result::{types::TransactionProgramResult, Check};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use solana_winternitz::hazmat::{self, OneTime, SigningKey};
use solana_xmss as xmss;
use vector_signer::{
    create_close_instruction, create_withdraw_instruction, execute, signed_hash, Approval, Options,
    SignError, VectorAccount, VectorError, VectorSigner, ID as PROGRAM_ID,
};

use crate::common::{
    account_len, advance, build_vector_account, expected_advanced_data, mollusk, passthrough,
    process_transaction, NONCE,
};
use crate::keys::{signature_len, xmss_identity, WINTERNITZ, XMSS};

/// The identity of the account whose first key is `key`: what it stores,
/// and what an advance replaces. The key, and for XMSS its lowest leaf that
/// may sign next.
type Identity = fn(key: &[u8]) -> Vec<u8>;

/// Where the identity starts in the account: after the header.
const KEY: usize = VectorAccount::HEADER_LEN;

fn winternitz(key: &[u8]) -> Vec<u8> {
    key.to_vec()
}

fn xmss(key: &[u8]) -> Vec<u8> {
    xmss_identity(key.try_into().unwrap()).to_vec()
}

#[test]
fn winternitz_rotates_without_moving_the_account() {
    round_trip::<hazmat::SecretKey>(&WINTERNITZ, winternitz, |signature| {
        signature.as_bytes().to_vec()
    });
}

#[test]
fn xmss_rotates_without_moving_the_account() {
    round_trip::<xmss::hazmat::SecretKey>(&XMSS, xmss, |signature| signature.as_bytes().to_vec());
}

/// The signer of the account created with `identity`: `key` signs, once, and
/// the account then stores `next_key`.
fn signer<'a, K: OneTime>(
    verifier: &Address,
    identity: &[u8],
    key: &'a mut SigningKey<K>,
    next_key: &[u8],
    wire: fn(K::Signature) -> Vec<u8>,
) -> VectorSigner<'a> {
    let sign = move |digest: &[u8; 32]| -> Result<Vec<u8>, SignError> {
        Ok(wire(key.sign(&signed_hash(digest)).unwrap()))
    };
    VectorSigner::new(*verifier, identity, signature_len(verifier), sign).with_next_key(next_key)
}

fn round_trip<K: OneTime>(
    verifier: &Address,
    identity: Identity,
    wire: fn(K::Signature) -> Vec<u8>,
) {
    let directory = tempfile::tempdir().unwrap();
    let mut first = SigningKey::<K>::create(directory.path().join("first.key")).unwrap();
    let mut second = SigningKey::<K>::create(directory.path().join("second.key")).unwrap();
    let third = SigningKey::<K>::create(directory.path().join("third.key")).unwrap();
    // What the account holds once `key` is its key: a new XMSS key starts
    // at leaf 0.
    let store = identity;
    // The first key names the account for good.
    let identity = store(first.verifying_key().as_ref());
    let stored_second = store(second.verifying_key().as_ref());
    let stored_third = store(third.verifying_key().as_ref());
    let mut one = signer(verifier, &identity, &mut first, &stored_second, wire);
    let mut two = signer(verifier, &identity, &mut second, &stored_third, wire);
    let vector = one.address();
    let payer = Address::new_unique();
    let mollusk = mollusk();
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(&identity));
    let receiver = Address::new_unique();
    let accounts = vec![
        (
            vector,
            build_vector_account(NONCE, verifier, &identity, rent + 5_000_000, &identity),
        ),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    let withdraw = create_withdraw_instruction(&vector, &receiver, 3_000_000);
    // The key changes in the `Advance`; the CPI still signs as the same
    // account.
    let options = Options::default();
    let executed = execute(&mut [one.at(NONCE)], &payer, &[withdraw], &options).unwrap();
    let (transaction, digest) = (executed.instructions, executed.next_nonce);

    // Without an `Advance`, nothing rotates and nothing moves.
    let result = process_transaction(&mollusk, &transaction[2..], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, VectorError::NotAdvanced.into())
    );
    assert_eq!(result.resulting_accounts, accounts);
    let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
    assert_eq!(result.program_result, TransactionProgramResult::Success);
    let rotated = result.resulting_accounts;
    let account = &rotated.iter().find(|(key, _)| *key == vector).unwrap().1;
    assert_eq!(
        account.data,
        expected_advanced_data(digest, verifier, &identity, &stored_second)
    );
    assert_eq!(account.lamports, rent + 2_000_000);
    assert_eq!(
        rotated
            .iter()
            .find(|(key, _)| *key == receiver)
            .unwrap()
            .1
            .lamports,
        4_000_000
    );

    let replay = process_transaction(&mollusk, &transaction, &rotated, &[]);
    assert_eq!(
        replay.program_result,
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(replay.resulting_accounts, rotated);

    // The next key signs exactly once. A failed action must roll back both
    // the new key and nonce, allowing these exact bytes to be retried.
    // More than the account holds.
    let withdraw = create_withdraw_instruction(&vector, &receiver, rent + 3_000_000);
    let executed = execute(&mut [two.at(digest)], &payer, &[withdraw], &options).unwrap();
    let (next_transaction, next_message) = (executed.instructions, executed.next_nonce);
    let failed = process_transaction(&mollusk, &next_transaction, &rotated, &[]);
    assert_eq!(
        failed.program_result,
        TransactionProgramResult::Failure(2, ProgramError::InsufficientFunds)
    );
    assert_eq!(failed.resulting_accounts, rotated);

    // Supply the missing funds, then rebroadcast without signing again.
    let mut funded = rotated.clone();
    funded
        .iter_mut()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1
        .lamports += rent + 2_000_000;
    let retry = process_transaction(&mollusk, &next_transaction, &funded, &[]);
    assert_eq!(retry.program_result, TransactionProgramResult::Success);
    let account = &retry
        .resulting_accounts
        .iter()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1;
    assert_eq!(
        account.data,
        expected_advanced_data(next_message, verifier, &identity, &stored_third)
    );
    assert_eq!(account.lamports, rent + 1_000_000);

    // Keep the nonce correct but restore the old key: the second signature
    // must only verify against the key installed by the first rotation.
    let mut wrong_key = funded;
    wrong_key
        .iter_mut()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1
        .data[KEY..]
        .copy_from_slice(&identity);
    let rejected = process_transaction(&mollusk, &next_transaction, &wrong_key, &[]);
    assert_eq!(
        rejected.program_result,
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );
}

/// Fills with a fixed stream: these keys are for tests only.
pub(crate) fn fill(
    state: &mut u64,
) -> impl FnMut(&mut [u8]) -> Result<(), solana_winternitz::SigningError> + '_ {
    move |bytes| {
        for byte in bytes {
            *state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (*state >> 56) as u8;
        }
        Ok(())
    }
}

/// The digest covers each signer's next key. A relayer that puts another
/// one in the `Verify` leaves a signature that still verifies, over a
/// digest that is no longer the transaction's: the `Advance`, the second
/// instruction, refuses, and the key stays.
#[test]
fn advance_refuses_a_next_key_changed_after_signing() {
    let mut state = 7;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let identity = key.verifying_key().to_bytes();
    let mut signer = VectorSigner::new(
        WINTERNITZ,
        &identity,
        signature_len(&WINTERNITZ),
        |digest| {
            let signature = key.sign_at(0, &signed_hash(digest), fill(&mut state));
            Ok(signature.unwrap().as_bytes().to_vec())
        },
    )
    .with_next_key(&[7; 41]);
    let vector = signer.address();
    let accounts = [(
        vector,
        build_vector_account(NONCE, &WINTERNITZ, &identity, 10_000_000, &identity),
    )];
    let mut advance = advance(&mut [signer.at(NONCE)], &[]).instructions;
    advance[0].data[1..42].copy_from_slice(&[8; 41]);
    let result = process_transaction(&mollusk(), &advance, &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(result.resulting_accounts, accounts);
}

/// A next key signed over a nonce account lands: the key is replaced and
/// only the nonce account moves. The program cannot see a second signature
/// by the same one-time key over another nonce account, so a signer must
/// never make one; once the first has landed, its verifier refuses the
/// second, by the key the account holds now.
#[test]
fn a_key_rotates_over_a_nonce_account_and_its_second_signature_is_refused() {
    let mut state = 7;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let identity = key.verifying_key().to_bytes();
    let next_key = [7; 41];
    let mut signer = VectorSigner::new(
        WINTERNITZ,
        &identity,
        signature_len(&WINTERNITZ),
        |digest| {
            let signature = key.sign_at(0, &signed_hash(digest), fill(&mut state));
            Ok(signature.unwrap().as_bytes().to_vec())
        },
    )
    .with_next_key(&next_key);
    let vector = signer.address();
    // Past the slot the nonce accounts were created in.
    let mollusk = crate::common::at(5);
    let nonces = [Address::new_unique(), Address::new_unique()];
    let first = [0x11; 32];
    let nonce_account = Account {
        lamports: 1_500_000,
        data: [&first[..], vector.as_ref(), &0u64.to_le_bytes()].concat(),
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    };
    let accounts = [
        (
            vector,
            build_vector_account(NONCE, &WINTERNITZ, &identity, 10_000_000, &identity),
        ),
        (nonces[0], nonce_account.clone()),
        (nonces[1], nonce_account),
    ];
    // The same key, over each nonce account. Signing twice with a one-time
    // key is what a signer must never do.
    let [landed, second] = nonces.map(|nonce| {
        let approval = Approval {
            nonce_account: Some((nonce, first)),
            ..signer.at(NONCE)
        };
        let executed = advance(&mut [approval], &[]);
        (executed.instructions, executed.next_nonce)
    });

    let result = process_transaction(&mollusk, &landed.0, &accounts, &[]);
    assert_eq!(result.program_result, TransactionProgramResult::Success);
    let after = result.resulting_accounts;
    assert_eq!(
        after[0].1.data,
        expected_advanced_data(NONCE, &WINTERNITZ, &identity, &next_key)
    );
    assert_eq!(after[1].1.data[..32], landed.1);
    assert_eq!(after[2], accounts[2]);

    let result = process_transaction(&mollusk, &second.0, &after, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(result.resulting_accounts, after);
}

#[test]
fn winternitz_account_closes() {
    closes::<hazmat::SecretKey>(&WINTERNITZ, winternitz, |signature| {
        signature.as_bytes().to_vec()
    });
}

#[test]
fn xmss_account_closes() {
    closes::<xmss::hazmat::SecretKey>(&XMSS, xmss, |signature| signature.as_bytes().to_vec());
}

/// `Close` empties the account like any other. Created again, it starts over at its first key (and, for XMSS,
/// leaf 0) with a fresh nonce, so no advance signed before verifies: only a
/// signer that kept its record of used keys and leaves may sign for it.
fn closes<K: OneTime>(verifier: &Address, identity: Identity, wire: fn(K::Signature) -> Vec<u8>) {
    let store = identity;
    let directory = tempfile::tempdir().unwrap();
    let mollusk = mollusk();
    let next = SigningKey::<K>::create(directory.path().join("next.key")).unwrap();
    let lamports = mollusk
        .sysvars
        .rent
        .minimum_balance(account_len(&store(next.verifying_key().as_ref())))
        + 5_000_000;
    let receiver = Address::new_unique();
    let next_key = store(next.verifying_key().as_ref()).to_vec();

    let mut key = SigningKey::<K>::create(directory.path().join("close.key")).unwrap();
    let identity = store(key.verifying_key().as_ref());
    let mut signer = signer(verifier, &identity, &mut key, &next_key, wire);
    let vector = signer.address();
    let close = passthrough(
        &[signer.at(NONCE)],
        &[create_close_instruction(&vector, &receiver)],
    );
    let result = process_transaction(
        &mollusk,
        &advance(&mut [signer.at(NONCE)], &[close]).instructions,
        &[
            (
                vector,
                build_vector_account(NONCE, verifier, &identity, lamports, &identity),
            ),
            (receiver, Account::new(1_000_000, 0, &Address::default())),
        ],
        &[
            Check::success(),
            Check::account(&vector).lamports(0).build(),
            Check::account(&receiver)
                .lamports(1_000_000 + lamports)
                .build(),
        ],
    );
    assert_eq!(result.program_result, TransactionProgramResult::Success);

    // Created again: the first key, leaf 0 and a nonce it never held.
    let (system, system_account) = mollusk_svm::program::keyed_account_for_system_program();
    let payer = Address::new_unique();
    let created = mollusk.process_and_validate_instruction(
        &signer.initialize(&payer)[0],
        &[
            (payer, Account::new(1_000_000_000, 0, &system)),
            (vector, Account::default()),
            (system, system_account),
            (
                *verifier,
                mollusk_svm::program::create_program_account_loader_v3(verifier),
            ),
        ],
        &[Check::success()],
    );
    let data = &created.get_account(&vector).unwrap().data;
    assert_eq!(&data[KEY..], &identity[..]);
    assert_ne!(&data[..32], &NONCE[..]);
}
