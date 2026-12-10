//! Full transaction execution: stable PDA, current-key authority and rollback.

use mollusk_svm::result::types::TransactionProgramResult;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_winternitz::hazmat::{self, OneTime, SigningKey};
use solana_xmss as xmss;
use vector_adapter::{winternitz_identity, xmss_identity, xmss_next_key, WINTERNITZ, XMSS};
use vector_core::{
    adapter_signature, advance_message, create_close_subinstruction,
    create_multi_advance_instruction, create_passthrough_instruction, create_verify_instructions,
    create_withdraw_subinstruction, find_vector_pda, rotating_advance_vector_digest, signer_digest,
    AdvanceSigner, Scheme, VectorError, NEVER_EXPIRES,
};
use vector_winternitz::WinternitzError;
use vector_xmss::XmssError;

use crate::common::{
    build_vector_account, expected_advanced_data, mollusk, process_transaction,
    rotating_advance_ixs, NONCE,
};

/// The identity of the account whose first key is `key`: what it stores.
/// After its verifier and lengths ([`STATE`] bytes) is what an advance
/// replaces: the key, and for XMSS its lowest leaf that may sign next.
type Identity = fn(key: &[u8]) -> Vec<u8>;
const STATE: usize = 36;

fn winternitz(key: &[u8]) -> Vec<u8> {
    winternitz_identity(key.try_into().unwrap())
}

fn xmss(key: &[u8]) -> Vec<u8> {
    xmss_identity(key.try_into().unwrap())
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

fn round_trip<K: OneTime>(scheme: &Scheme, identity: Identity, wire: fn(K::Signature) -> Vec<u8>) {
    let directory = tempfile::tempdir().unwrap();
    let mut first = SigningKey::<K>::create(directory.path().join("first.key")).unwrap();
    let mut second = SigningKey::<K>::create(directory.path().join("second.key")).unwrap();
    let third = SigningKey::<K>::create(directory.path().join("third.key")).unwrap();
    // What the account holds once `key` is its key: a new XMSS key starts
    // at leaf 0.
    let store = identity;
    // The first key names the account for good.
    let identity = store(first.verifying_key().as_ref());
    let (vector, _) = find_vector_pda(scheme, &identity);
    let stored = identity.clone();
    let mollusk = mollusk();
    let rent = mollusk.sysvars.rent.minimum_balance(scheme.account_len);
    let receiver = Address::new_unique();
    let accounts = vec![
        (
            vector,
            build_vector_account(NONCE, scheme, &identity, rent + 5_000_000, &stored),
        ),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    let withdraw = create_withdraw_subinstruction(scheme, &identity, &receiver, 3_000_000);
    let passthrough = create_passthrough_instruction(scheme, &identity, &[withdraw]);
    // The key changes in the `Advance`; the CPI still signs as the same
    // account.
    let next_key = store(second.verifying_key().as_ref())[STATE..].to_vec();
    let digest = rotating_advance_vector_digest(
        scheme,
        &NONCE,
        &identity,
        &next_key,
        &[],
        std::slice::from_ref(&passthrough),
        None,
    );
    let signature = wire(first.sign(&crate::common::signed_hash(&digest)).unwrap());
    let [verify, advance] = rotating_advance_ixs(scheme, &identity, &next_key, &digest, &signature);

    // Without an `Advance`, nothing rotates and nothing moves.
    let result = process_transaction(&mollusk, &[&passthrough], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, VectorError::NotAdvanced.into())
    );
    assert_eq!(result.resulting_accounts, accounts);
    // The signature covers the next key: with another one, the digest the
    // key signed is not the advance's.
    let [_, changed] = rotating_advance_ixs(
        scheme,
        &identity,
        &store(third.verifying_key().as_ref())[STATE..],
        &digest,
        &signature,
    );
    let result = process_transaction(&mollusk, &[&verify, &changed, &passthrough], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(result.resulting_accounts, accounts);

    let transaction = [verify, advance, passthrough];
    let result = process_transaction(
        &mollusk,
        &transaction.iter().collect::<Vec<_>>(),
        &accounts,
        &[],
    );
    assert_eq!(result.program_result, TransactionProgramResult::Success);
    let rotated = result.resulting_accounts;
    let stored_second = store(second.verifying_key().as_ref());
    let account = &rotated.iter().find(|(key, _)| *key == vector).unwrap().1;
    assert_eq!(
        account.data,
        expected_advanced_data(digest, scheme, &identity, &stored_second)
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

    let replay = process_transaction(
        &mollusk,
        &transaction.iter().collect::<Vec<_>>(),
        &rotated,
        &[],
    );
    assert_eq!(
        replay.program_result,
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(replay.resulting_accounts, rotated);

    // The next key signs exactly once. A failed action must roll back both
    // the new key and nonce, allowing these exact bytes to be retried.
    // More than the account holds.
    let withdraw = create_withdraw_subinstruction(scheme, &identity, &receiver, rent + 3_000_000);
    let passthrough = create_passthrough_instruction(scheme, &identity, &[withdraw]);
    let next_key = store(third.verifying_key().as_ref())[STATE..].to_vec();
    let next_digest = rotating_advance_vector_digest(
        scheme,
        &digest,
        &identity,
        &next_key,
        &[],
        std::slice::from_ref(&passthrough),
        None,
    );
    let next_signature = wire(
        second
            .sign(&crate::common::signed_hash(&next_digest))
            .unwrap(),
    );
    let [verify, advance] =
        rotating_advance_ixs(scheme, &identity, &next_key, &next_digest, &next_signature);
    let next_transaction = [verify, advance, passthrough];
    let failed = process_transaction(
        &mollusk,
        &next_transaction.iter().collect::<Vec<_>>(),
        &rotated,
        &[],
    );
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
    let retry = process_transaction(
        &mollusk,
        &next_transaction.iter().collect::<Vec<_>>(),
        &funded,
        &[],
    );
    assert_eq!(retry.program_result, TransactionProgramResult::Success);
    let account = &retry
        .resulting_accounts
        .iter()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1;
    let stored_third = store(third.verifying_key().as_ref());
    assert_eq!(
        account.data,
        expected_advanced_data(next_digest, scheme, &identity, &stored_third)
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
        .data[76..]
        .copy_from_slice(&identity);
    let rejected = process_transaction(
        &mollusk,
        &next_transaction.iter().collect::<Vec<_>>(),
        &wrong_key,
        &[],
    );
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

#[test]
fn winternitz_key_signs_once() {
    let mut state = 1;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let next = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let current_key = key.verifying_key().to_bytes();
    let identity = winternitz(&current_key);
    let next_key = next.verifying_key().to_bytes();
    let (vector, _) = find_vector_pda(&WINTERNITZ, &identity);
    let mollusk = mollusk();
    let rent = mollusk.sysvars.rent.minimum_balance(WINTERNITZ.account_len);
    let accounts = [(
        vector,
        build_vector_account(NONCE, &WINTERNITZ, &identity, rent, &identity),
    )];
    let mut send = |next_key: &[u8]| {
        let digest = rotating_advance_vector_digest(
            &WINTERNITZ,
            &NONCE,
            &identity,
            next_key,
            &[],
            &[],
            None,
        );
        let signature = key
            .sign_at(0, &crate::common::signed_hash(&digest), fill(&mut state))
            .unwrap();
        let [verify, advance] = rotating_advance_ixs(
            &WINTERNITZ,
            &identity,
            next_key,
            &digest,
            signature.as_bytes(),
        );
        let result = process_transaction(&mollusk, &[&verify, &advance], &accounts, &[]);
        (result.program_result, result.resulting_accounts, digest)
    };

    // Keeping the key would let it sign again.
    let (result, resulting, _) = send(&current_key);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(0, WinternitzError::KeyReused.into())
    );
    assert_eq!(resulting, accounts);

    // A co-signer needs nothing but its `Advance`: the key is replaced there.
    let (result, resulting, digest) = send(&next_key);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(
        resulting[0].1.data,
        expected_advanced_data(digest, &WINTERNITZ, &identity, &winternitz(&next_key))
    );

    // Listed twice in one `Advance`, the account is refused: every `Verify`
    // runs before the advance, so both entries would be checked against the
    // one key, which would then have signed two digests.
    let signer = AdvanceSigner {
        next_key: &next_key,
        ..AdvanceSigner::new(&WINTERNITZ, &identity)
    };
    let message = advance_message(NEVER_EXPIRES, &[signer, signer], &[], &[], None);
    let first_digest = signer_digest(&message, &NONCE, &vector, &next_key);
    let second_digest = signer_digest(&message, &first_digest, &vector, &next_key);
    let mut sign = |digest| {
        key.sign_at(0, &crate::common::signed_hash(digest), fill(&mut state))
            .unwrap()
    };
    let (first, second) = (sign(&first_digest), sign(&second_digest));
    let twice = create_multi_advance_instruction(
        NEVER_EXPIRES,
        &[
            (
                signer,
                &adapter_signature(&first_digest, first.as_bytes())[..],
            ),
            (
                signer,
                &adapter_signature(&second_digest, second.as_bytes())[..],
            ),
        ],
    );
    let verifies = create_verify_instructions(&[signer, signer], 0);
    let result = process_transaction(
        &mollusk,
        &[&verifies[0], &verifies[1], &twice],
        &accounts,
        &[],
    );
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, ProgramError::InvalidInstructionData)
    );
    assert_eq!(result.resulting_accounts, accounts);
}

#[test]
fn xmss_leaf_signs_once_and_the_last_leaf_must_rotate() {
    let mut state = 2;
    let key = xmss::hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let next = xmss::hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let key_bytes = key.verifying_key().to_bytes();
    let next_bytes = next.verifying_key().to_bytes();
    let identity = xmss(&key_bytes);
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let mollusk = mollusk();
    let rent = mollusk.sysvars.rent.minimum_balance(XMSS.account_len);
    // What the account holds with `key` at `next_leaf`.
    let holding =
        |key, next_leaf| [&identity[..STATE], &xmss_next_key(key, next_leaf)[..]].concat();
    let account = |next_leaf| {
        let stored = holding(&key_bytes, next_leaf);
        [(
            vector,
            build_vector_account(NONCE, &XMSS, &identity, rent, &stored),
        )]
    };
    // The account at `next_leaf`; `leaf` signs, naming `next` as what it
    // holds after.
    let mut send = |next_leaf, leaf, next: [u8; XMSS.next_key_len]| {
        let digest =
            rotating_advance_vector_digest(&XMSS, &NONCE, &identity, &next, &[], &[], None);
        let signature = key
            .sign_at(leaf, &crate::common::signed_hash(&digest), fill(&mut state))
            .unwrap();
        let [verify, advance] =
            rotating_advance_ixs(&XMSS, &identity, &next, &digest, signature.as_bytes());
        let result = process_transaction(&mollusk, &[&verify, &advance], &account(next_leaf), &[]);
        (
            result.program_result,
            result.resulting_accounts[0].1.data.clone(),
            digest,
        )
    };
    let refused = |error: ProgramError| TransactionProgramResult::Failure(0, error);

    // A leaf below the counter has signed already, whatever the nonce says.
    let (result, data, _) = send(5, 4, xmss_next_key(&key_bytes, 5));
    assert_eq!(result, refused(XmssError::LeafUsed.into()));
    assert_eq!(data, account(5)[0].1.data);
    // Keeping the key moves the counter past the leaf, and nowhere else.
    for next_leaf in [5, 7] {
        let (result, ..) = send(5, 5, xmss_next_key(&key_bytes, next_leaf));
        assert_eq!(result, refused(ProgramError::InvalidInstructionData));
    }
    let (result, data, digest) = send(5, 5, xmss_next_key(&key_bytes, 6));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(
        data,
        expected_advanced_data(digest, &XMSS, &identity, &holding(&key_bytes, 6))
    );

    // After the last leaf the key cannot sign again: it must be replaced.
    let last = xmss::LEAVES - 1;
    let (result, ..) = send(last, last, xmss_next_key(&key_bytes, last + 1));
    assert_eq!(result, refused(XmssError::TreeExhausted.into()));
    // Another key starts at its leaf 0.
    let (result, ..) = send(last, last, xmss_next_key(&next_bytes, 1));
    assert_eq!(result, refused(ProgramError::InvalidInstructionData));
    let (result, data, digest) = send(last, last, xmss_next_key(&next_bytes, 0));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(
        data,
        expected_advanced_data(digest, &XMSS, &identity, &holding(&next_bytes, 0))
    );
}

/// Offline, a rotated account is checked against the key it holds now, not
/// the one that named it.
#[test]
fn a_rotated_key_verifies_against_the_key_the_account_holds_now() {
    use vector_core::{verify_advance, AdvanceEntry, SignerNonce, VerifyError};

    let directory = tempfile::tempdir().unwrap();
    let first = SigningKey::<hazmat::SecretKey>::create(directory.path().join("1.key")).unwrap();
    let mut second =
        SigningKey::<hazmat::SecretKey>::create(directory.path().join("2.key")).unwrap();
    let third = SigningKey::<hazmat::SecretKey>::create(directory.path().join("3.key")).unwrap();
    let identity = winternitz(first.verifying_key().as_ref());
    let current = winternitz(second.verifying_key().as_ref());
    let next_key = third.verifying_key().as_ref().to_vec();
    let (vector, _) = find_vector_pda(&WINTERNITZ, &identity);

    // The account was rotated to `second`; `second` signs, naming `third`.
    let signer = AdvanceSigner {
        next_key: &next_key,
        ..AdvanceSigner::new(&WINTERNITZ, &identity)
    };
    let message = advance_message(NEVER_EXPIRES, &[signer], &[], &[], None);
    let digest = signer_digest(&message, &NONCE, &vector, &next_key);
    let signature = second.sign(&crate::common::signed_hash(&digest)).unwrap();
    let signature = adapter_signature(&digest, signature.as_bytes());

    let mut entry = AdvanceEntry::new(signer, SignerNonce::Vector(NONCE), &signature);
    assert_eq!(
        verify_advance(NEVER_EXPIRES, &[entry], &[], &[], None, None),
        Err(VerifyError::SignatureInvalid)
    );
    entry.current_key = Some(&current);
    assert_eq!(
        verify_advance(NEVER_EXPIRES, &[entry], &[], &[], None, None).unwrap(),
        [digest]
    );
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

/// `Close` and a `Withdraw` of every lamport empty the account like any
/// other. Created again, it starts over at its first key (and, for XMSS,
/// leaf 0) with a fresh nonce, so no advance signed before verifies: only a
/// signer that kept its record of used keys and leaves may sign for it.
fn closes<K: OneTime>(scheme: &Scheme, identity: Identity, wire: fn(K::Signature) -> Vec<u8>) {
    let store = identity;
    let directory = tempfile::tempdir().unwrap();
    let mollusk = mollusk();
    let lamports = mollusk.sysvars.rent.minimum_balance(scheme.account_len) + 5_000_000;
    let receiver = Address::new_unique();
    let next = SigningKey::<K>::create(directory.path().join("next.key")).unwrap();
    let next_key = store(next.verifying_key().as_ref())[STATE..].to_vec();

    // Each attempt signs with a key of its own, over an account of its own,
    // so no one-time key signs twice.
    let attempt = |name: &str, action: fn(&Scheme, &[u8], &Address, u64) -> Instruction| {
        let mut key = SigningKey::<K>::create(directory.path().join(name)).unwrap();
        let identity = store(key.verifying_key().as_ref());
        let (vector, _) = find_vector_pda(scheme, &identity);
        let stored = identity.clone();
        let account = build_vector_account(NONCE, scheme, &identity, lamports, &stored);
        let passthrough = create_passthrough_instruction(
            scheme,
            &identity,
            &[action(scheme, &identity, &receiver, lamports)],
        );
        let digest = rotating_advance_vector_digest(
            scheme,
            &NONCE,
            &identity,
            &next_key,
            &[],
            std::slice::from_ref(&passthrough),
            None,
        );
        let signature = wire(key.sign(&crate::common::signed_hash(&digest)).unwrap());
        let [verify, advance] =
            rotating_advance_ixs(scheme, &identity, &next_key, &digest, &signature);
        let result = process_transaction(
            &mollusk,
            &[&verify, &advance, &passthrough],
            &[
                (vector, account),
                (receiver, Account::new(1_000_000, 0, &Address::default())),
            ],
            &[],
        );
        assert_eq!(result.program_result, TransactionProgramResult::Success);
        let balance = |address: &Address| {
            result
                .resulting_accounts
                .iter()
                .find(|(key, _)| key == address)
                .unwrap()
                .1
                .lamports
        };
        (identity, stored, balance(&vector), balance(&receiver))
    };

    let (identity, stored, emptied, received) =
        attempt("close.key", |scheme, identity, receiver, _| {
            create_close_subinstruction(scheme, identity, receiver)
        });
    assert_eq!((emptied, received), (0, 1_000_000 + lamports));
    let (_, _, emptied, received) = attempt("all.key", |scheme, identity, receiver, lamports| {
        create_withdraw_subinstruction(scheme, identity, receiver, lamports)
    });
    assert_eq!((emptied, received), (0, 1_000_000 + lamports));

    // Created again: the first key, leaf 0 and a nonce it never held.
    let (vector, _) = find_vector_pda(scheme, &identity);
    let (system, system_account) = mollusk_svm::program::keyed_account_for_system_program();
    let payer = Address::new_unique();
    let created = mollusk.process_instruction(
        &vector_core::create_initialize_instruction(&payer, scheme, &identity),
        &[
            (payer, Account::new(1_000_000_000, 0, &system)),
            (vector, Account::default()),
            (system, system_account),
        ],
    );
    assert!(
        created.program_result.is_ok(),
        "{:?}",
        created.program_result
    );
    let data = &created
        .resulting_accounts
        .iter()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1
        .data;
    assert_eq!(&data[76..], &stored[..]);
    assert_ne!(&data[..32], &NONCE[..]);
}
