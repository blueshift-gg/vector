//! Full transaction execution: stable PDA, current-key authority and rollback.

use mollusk_svm::result::types::TransactionProgramResult;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_winternitz::hazmat::{self, OneTime, SigningKey};
use solana_xmss as xmss;
use vector_core::{
    advance_message, create_advance_instructions, create_close_subinstruction,
    create_passthrough_instruction, create_withdraw_subinstruction, find_vector_pda, signed_nonce,
    xmss_identity, xmss_next_key, AdvanceSigner, PassthroughSigner, Scheme, VectorAccount,
    VectorError, PROGRAM_ID, WINTERNITZ, XMSS,
};
use vector_winternitz::WinternitzError;
use vector_xmss::XmssError;

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mollusk, process_transaction, refs,
    NONCE,
};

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
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(&identity));
    let receiver = Address::new_unique();
    let accounts = vec![
        (
            vector,
            build_vector_account(NONCE, scheme, &identity, rent + 5_000_000, &stored),
        ),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    let withdraw = create_withdraw_subinstruction(scheme, &identity, &receiver, 3_000_000);
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(scheme, &identity)],
        &[withdraw],
    );
    // The key changes in the `Advance`; the CPI still signs as the same
    // account.
    let next_key = store(second.verifying_key().as_ref()).to_vec();
    let message = advance_message(
        None,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(scheme, &identity)
            },
            NONCE,
        )],
        &[],
        std::slice::from_ref(&passthrough),
        None,
    );
    let signature = wire(first.sign(&crate::common::signed_hash(&message)).unwrap());
    let advance = create_advance_instructions(
        None,
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(scheme, &identity)
            },
            &signature,
        )],
    );

    // Without an `Advance`, nothing rotates and nothing moves.
    let result = process_transaction(&mollusk, &[&passthrough], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, VectorError::NotAdvanced.into())
    );
    assert_eq!(result.resulting_accounts, accounts);
    let transaction = [advance, vec![passthrough]].concat();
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
        expected_advanced_data(message, scheme, &identity, &stored_second)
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
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(scheme, &identity)],
        &[withdraw],
    );
    let next_key = store(third.verifying_key().as_ref()).to_vec();
    let next_message = advance_message(
        None,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(scheme, &identity)
            },
            message,
        )],
        &[],
        std::slice::from_ref(&passthrough),
        None,
    );
    let next_signature = wire(
        second
            .sign(&crate::common::signed_hash(&next_message))
            .unwrap(),
    );
    let advance = create_advance_instructions(
        None,
        &next_message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(scheme, &identity)
            },
            &next_signature,
        )],
    );
    let next_transaction = [advance, vec![passthrough]].concat();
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
        expected_advanced_data(next_message, scheme, &identity, &stored_third)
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
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(&identity));
    let accounts = [(
        vector,
        build_vector_account(NONCE, &WINTERNITZ, &identity, rent, &identity),
    )];
    let mut send = |next_key: &[u8]| {
        let message = advance_message(
            None,
            &[(
                AdvanceSigner {
                    next_key,
                    ..AdvanceSigner::new(&WINTERNITZ, &identity)
                },
                NONCE,
            )],
            &[],
            &[],
            None,
        );
        let signature = key
            .sign_at(0, &crate::common::signed_hash(&message), fill(&mut state))
            .unwrap();
        let advance = create_advance_instructions(
            None,
            &message,
            &[(
                AdvanceSigner {
                    next_key,
                    ..AdvanceSigner::new(&WINTERNITZ, &identity)
                },
                signature.as_bytes(),
            )],
        );
        let result = process_transaction(&mollusk, &refs(&advance), &accounts, &[]);
        (result.program_result, result.resulting_accounts, message)
    };

    // Keeping the key would let it sign again.
    let (result, resulting, _) = send(&current_key);
    assert_eq!(
        result,
        TransactionProgramResult::Failure(0, WinternitzError::KeyReused.into())
    );
    assert_eq!(resulting, accounts);

    // A co-signer needs nothing but its `Advance`: the key is replaced there.
    let (result, resulting, message) = send(&next_key);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(
        resulting[0].1.data,
        expected_advanced_data(message, &WINTERNITZ, &identity, &winternitz(&next_key))
    );

    // Listed twice in one `Advance`, the account is refused, as any is.
    let signer = AdvanceSigner {
        next_key: &next_key,
        ..AdvanceSigner::new(&WINTERNITZ, &identity)
    };
    let message = advance_message(None, &[(signer, NONCE), (signer, NONCE)], &[], &[], None);
    let signature = key
        .sign_at(0, &crate::common::signed_hash(&message), fill(&mut state))
        .unwrap();
    let twice = create_advance_instructions(
        None,
        &message,
        &[
            (signer, signature.as_bytes()),
            (signer, signature.as_bytes()),
        ],
    );
    // Both `Verify`s pass: it is the `Advance`, the third instruction, that
    // refuses.
    let result = process_transaction(&mollusk, &refs(&twice), &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(2, VectorError::ListedTwice.into())
    );
    assert_eq!(result.resulting_accounts, accounts);
}

/// The message covers each signer's next key. A relayer that puts another
/// one in the `Verify` leaves a signature that still verifies, over a
/// message that is no longer the transaction's: the `Advance`, the second
/// instruction, refuses, and the key stays.
#[test]
fn advance_refuses_a_next_key_changed_after_signing() {
    let mut state = 7;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let identity = key.verifying_key().to_bytes();
    let (vector, _) = find_vector_pda(&WINTERNITZ, &identity);
    let accounts = [(
        vector,
        build_vector_account(NONCE, &WINTERNITZ, &identity, 10_000_000, &identity),
    )];
    let signer = AdvanceSigner {
        next_key: &[7; 41],
        ..AdvanceSigner::new(&WINTERNITZ, &identity)
    };
    let message = advance_message(None, &[(signer, NONCE)], &[], &[], None);
    let signature = key
        .sign_at(0, &crate::common::signed_hash(&message), fill(&mut state))
        .unwrap();
    let mut advance =
        create_advance_instructions(None, &message, &[(signer, signature.as_bytes())]);
    advance[0].data[1..42].copy_from_slice(&[8; 41]);
    let result = process_transaction(&mollusk(), &refs(&advance), &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(result.resulting_accounts, accounts);
}

/// A key that changes signs over its account's own nonce only: over a nonce
/// account, a second signature by the same key could be in flight over
/// another. `InitializeNonce` makes one for any vector; `Advance` refuses to
/// rotate over it.
#[test]
fn a_key_that_rotates_never_signs_over_a_nonce_account() {
    let mut state = 7;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let identity = key.verifying_key().to_bytes();
    let next_key = [7; 41];
    let (vector, _) = find_vector_pda(&WINTERNITZ, &identity);
    let mut mollusk = mollusk();
    // Past the slot the nonce account was created in.
    mollusk.warp_to_slot(5);
    let nonce = Address::new_unique();
    let first = [0x11; 32];
    let accounts = [
        (
            vector,
            build_vector_account(NONCE, &WINTERNITZ, &identity, 10_000_000, &identity),
        ),
        (
            nonce,
            Account {
                lamports: 1_500_000,
                data: [&first[..], vector.as_ref(), &0u64.to_le_bytes()].concat(),
                owner: PROGRAM_ID,
                executable: false,
                rent_epoch: 0,
            },
        ),
    ];
    let signer = AdvanceSigner {
        next_key: &next_key,
        nonce_account: Some(nonce),
        ..AdvanceSigner::new(&WINTERNITZ, &identity)
    };
    let nonce_signed = signed_nonce(&first, &NONCE);
    let message = advance_message(None, &[(signer, nonce_signed)], &[], &[], None);
    let signature = key
        .sign_at(0, &crate::common::signed_hash(&message), fill(&mut state))
        .unwrap();
    let advance = create_advance_instructions(None, &message, &[(signer, signature.as_bytes())]);
    let result = process_transaction(&mollusk, &refs(&advance), &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, VectorError::KeyRotates.into())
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
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(&identity));
    // What the account holds with `key` at `next_leaf`.
    let holding = xmss_next_key;
    let account = |next_leaf| {
        let stored = holding(&key_bytes, next_leaf);
        [(
            vector,
            build_vector_account(NONCE, &XMSS, &identity, rent, &stored),
        )]
    };
    // The account at `next_leaf`; `leaf` signs, naming `next` as what it
    // holds after.
    let mut send = |next_leaf, leaf, next: [u8; 45]| {
        let message = advance_message(
            None,
            &[(
                AdvanceSigner {
                    next_key: &next,
                    ..AdvanceSigner::new(&XMSS, &identity)
                },
                NONCE,
            )],
            &[],
            &[],
            None,
        );
        let signature = key
            .sign_at(
                leaf,
                &crate::common::signed_hash(&message),
                fill(&mut state),
            )
            .unwrap();
        let advance = create_advance_instructions(
            None,
            &message,
            &[(
                AdvanceSigner {
                    next_key: &next,
                    ..AdvanceSigner::new(&XMSS, &identity)
                },
                signature.as_bytes(),
            )],
        );
        let result = process_transaction(&mollusk, &refs(&advance), &account(next_leaf), &[]);
        (
            result.program_result,
            result.resulting_accounts[0].1.data.clone(),
            message,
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
    let (result, data, message) = send(5, 5, xmss_next_key(&key_bytes, 6));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(
        data,
        expected_advanced_data(message, &XMSS, &identity, &holding(&key_bytes, 6))
    );

    // After the last leaf the key cannot sign again: it must be replaced.
    let last = xmss::LEAVES - 1;
    let (result, ..) = send(last, last, xmss_next_key(&key_bytes, last + 1));
    assert_eq!(result, refused(XmssError::TreeExhausted.into()));
    // Another key starts at its leaf 0.
    let (result, ..) = send(last, last, xmss_next_key(&next_bytes, 1));
    assert_eq!(result, refused(ProgramError::InvalidInstructionData));
    let (result, data, message) = send(last, last, xmss_next_key(&next_bytes, 0));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(
        data,
        expected_advanced_data(message, &XMSS, &identity, &holding(&next_bytes, 0))
    );
}

/// Offline, a rotated account is checked against the key it holds now, not
/// the one that named it.
#[test]
fn a_rotated_key_verifies_against_the_key_the_account_holds_now() {
    use vector_core::{verify_advance, AdvanceEntry, VerifyError};

    let directory = tempfile::tempdir().unwrap();
    let first = SigningKey::<hazmat::SecretKey>::create(directory.path().join("1.key")).unwrap();
    let mut second =
        SigningKey::<hazmat::SecretKey>::create(directory.path().join("2.key")).unwrap();
    let third = SigningKey::<hazmat::SecretKey>::create(directory.path().join("3.key")).unwrap();
    let identity = winternitz(first.verifying_key().as_ref());
    let current = winternitz(second.verifying_key().as_ref());
    let next_key = third.verifying_key().as_ref().to_vec();

    // The account was rotated to `second`; `second` signs, naming `third`.
    let signer = AdvanceSigner {
        next_key: &next_key,
        ..AdvanceSigner::new(&WINTERNITZ, &identity)
    };
    let message = advance_message(None, &[(signer, NONCE)], &[], &[], None);
    let signature = second.sign(&crate::common::signed_hash(&message)).unwrap();

    let mut entry = AdvanceEntry::new(signer, NONCE, signature.as_bytes());
    assert_eq!(
        verify_advance(None, &[entry], &[], &[], None, None),
        Err(VerifyError::SignatureInvalid)
    );
    entry.current_key = Some(&current);
    assert_eq!(
        verify_advance(None, &[entry], &[], &[], None, None),
        Ok(message)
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
    let next = SigningKey::<K>::create(directory.path().join("next.key")).unwrap();
    let lamports = mollusk
        .sysvars
        .rent
        .minimum_balance(account_len(&store(next.verifying_key().as_ref())))
        + 5_000_000;
    let receiver = Address::new_unique();
    let next_key = store(next.verifying_key().as_ref()).to_vec();

    // Each attempt signs with a key of its own, over an account of its own,
    // so no one-time key signs twice.
    let attempt = |name: &str, action: fn(&Scheme, &[u8], &Address, u64) -> Instruction| {
        let mut key = SigningKey::<K>::create(directory.path().join(name)).unwrap();
        let identity = store(key.verifying_key().as_ref());
        let (vector, _) = find_vector_pda(scheme, &identity);
        let stored = identity.clone();
        let account = build_vector_account(NONCE, scheme, &identity, lamports, &stored);
        let passthrough = create_passthrough_instruction(
            &[PassthroughSigner::vector(scheme, &identity)],
            &[action(scheme, &identity, &receiver, lamports)],
        );
        let message = advance_message(
            None,
            &[(
                AdvanceSigner {
                    next_key: &next_key,
                    ..AdvanceSigner::new(scheme, &identity)
                },
                NONCE,
            )],
            &[],
            std::slice::from_ref(&passthrough),
            None,
        );
        let signature = wire(key.sign(&crate::common::signed_hash(&message)).unwrap());
        let advance = create_advance_instructions(
            None,
            &message,
            &[(
                AdvanceSigner {
                    next_key: &next_key,
                    ..AdvanceSigner::new(scheme, &identity)
                },
                &signature,
            )],
        );
        let result = process_transaction(
            &mollusk,
            &[&advance[0], &advance[1], &passthrough],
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
    assert_eq!(&data[KEY..], &stored[..]);
    assert_ne!(&data[..32], &NONCE[..]);
}
