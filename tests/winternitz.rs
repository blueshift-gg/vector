//! One-time authorization through Vector's existing handlers.

use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check},
};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_close_subinstruction,
    create_initialize_instruction, create_passthrough_instruction, create_withdraw_subinstruction,
    find_vector_pda, AdvanceSigner, PassthroughSigner, VectorAccount, ID as PROGRAM_ID,
};
use solana_winternitz::{self as winternitz, hazmat};

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mollusk, process_transaction, NONCE,
};
use crate::keys::WINTERNITZ;

/// Where the key starts in the account: after the header.
const KEY: usize = VectorAccount::HEADER_LEN;

/// Rent for a Winternitz account.
fn rent() -> u64 {
    mollusk()
        .sysvars
        .rent
        .minimum_balance(account_len(&[0; winternitz::PUBLIC_KEY_LEN]))
}

#[test]
fn initialize_and_client_encoding() {
    let mollusk = mollusk();
    let public_key: [u8; winternitz::PUBLIC_KEY_LEN] = core::array::from_fn(|i| i as u8);
    let identity = public_key;
    let (vector, bump) = find_vector_pda(&WINTERNITZ, &identity);
    // Shared with sdk/ts/test/winternitz.test.ts.
    assert_eq!(
        vector.to_string(),
        "HWuuRM4UpgamkTf1yXQwAxpb38X6uzuKteeMPg8tayrv"
    );
    assert_eq!(bump, 253);
    let receiver = Address::new_from_array([9; 32]);
    let close = create_close_subinstruction(&WINTERNITZ, &identity, &receiver);
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&WINTERNITZ, &identity)],
        &[close],
    );
    assert_eq!(
        advance_message(
            &[(
                AdvanceSigner {
                    next_key: &[7; 41],
                    ..AdvanceSigner::new(&WINTERNITZ, &identity)
                },
                NONCE
            )],
            &[],
            &[passthrough],
            None,
            None
        ),
        [
            183, 169, 137, 101, 48, 167, 167, 203, 62, 121, 61, 177, 70, 88, 22, 253, 235, 85, 145,
            101, 248, 222, 130, 220, 139, 237, 253, 151, 255, 73, 141, 18
        ],
    );

    let (system, system_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let accounts = [
        (payer, Account::new(1_000_000_000, 0, &system)),
        (vector, Account::default()),
        (system, system_account),
        (
            WINTERNITZ,
            mollusk_svm::program::create_program_account_loader_v3(&WINTERNITZ),
        ),
    ];
    let initialize = create_initialize_instruction(&payer, &WINTERNITZ, &public_key);
    let result = mollusk.process_and_validate_instruction(
        &initialize,
        &accounts,
        &[
            Check::success(),
            Check::account(&vector)
                .owner(&PROGRAM_ID)
                .space(account_len(&identity))
                .build(),
        ],
    );
    let stored = &result
        .resulting_accounts
        .iter()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1
        .data;
    assert_eq!(
        &stored[32..64],
        &solana_vector_sdk::vector_seed(&WINTERNITZ, &identity)
    );
    assert_eq!(&stored[64..96], WINTERNITZ.as_ref());
    let (_, system_bump) = solana_vector_sdk::find_system_pda(&vector);
    assert_eq!(stored[104..112], [bump, system_bump, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&stored[KEY..], &identity);
}

#[test]
fn signature_binds_withdrawal_and_rejects_replay() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = winternitz::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = public_key;
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&WINTERNITZ, &identity);
    let lamports = rent() + 5_000_000;
    let account = build_vector_account(NONCE, &WINTERNITZ, &identity, lamports, &identity);
    let receiver = Address::new_unique();
    let other = Address::new_unique();
    let withdraw = create_withdraw_subinstruction(&WINTERNITZ, &identity, &receiver, 5_000_000);
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&WINTERNITZ, &identity)],
        &[withdraw],
    );
    let next_key = [7; 41];
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&WINTERNITZ, &identity)
            },
            NONCE,
        )],
        &[],
        std::slice::from_ref(&passthrough),
        None,
        None,
    );
    let signature = signer
        .sign(&crate::common::signed_hash(&message))
        .unwrap()
        .to_bytes();
    let advance = |signature: &[u8]| {
        create_advance_instructions(
            &message,
            &[(
                AdvanceSigner {
                    next_key: &next_key,
                    ..AdvanceSigner::new(&WINTERNITZ, &identity)
                },
                signature,
            )],
            None,
        )
    };
    let expected = expected_advanced_data(message, &WINTERNITZ, &identity, &next_key);

    let other_withdraw = create_withdraw_subinstruction(&WINTERNITZ, &identity, &other, 5_000_000);
    let changed_action = create_passthrough_instruction(
        &[PassthroughSigner::vector(&WINTERNITZ, &identity)],
        &[other_withdraw],
    );
    let mut tampered = signature;
    tampered[winternitz::SIGNATURE_LEN - 1] ^= 1;
    let mut wrong_key = account.clone();
    wrong_key.data[KEY] ^= 1;
    let mut advanced = account.clone();
    advanced.data = expected.clone();

    // Reuse the one signature across adversarial inputs, never sign twice.
    for (bytes, state, action, error) in [
        (
            signature.as_slice(),
            account.clone(),
            changed_action,
            ProgramError::MissingRequiredSignature,
        ),
        (
            tampered.as_slice(),
            account.clone(),
            passthrough.clone(),
            ProgramError::MissingRequiredSignature,
        ),
        (
            &signature[..winternitz::SIGNATURE_LEN - 1],
            account.clone(),
            passthrough.clone(),
            ProgramError::InvalidInstructionData,
        ),
        (
            signature.as_slice(),
            wrong_key,
            passthrough.clone(),
            ProgramError::MissingRequiredSignature,
        ),
        (
            signature.as_slice(),
            advanced,
            passthrough.clone(),
            ProgramError::MissingRequiredSignature,
        ),
    ] {
        let [verify, invalid] = &advance(bytes)[..] else {
            unreachable!()
        };
        process_transaction(
            &mollusk,
            &[verify, invalid, &action],
            &[
                (vector, state.clone()),
                (receiver, Account::new(1_000_000, 0, &Address::default())),
                (other, Account::new(1_000_000, 0, &Address::default())),
            ],
            &[
                Check::err(error),
                Check::account(&vector).data(&state.data).build(),
            ],
        );
    }

    let [verify, advance] = &advance(&signature)[..] else {
        unreachable!()
    };
    let result = process_transaction(
        &mollusk,
        &[verify, advance, &passthrough],
        &[
            (vector, account),
            (receiver, Account::new(1_000_000, 0, &Address::default())),
        ],
        &[
            Check::success(),
            Check::account(&vector).data(&expected).build(),
            Check::account(&vector)
                .lamports(lamports - 5_000_000)
                .build(),
            Check::account(&receiver).lamports(6_000_000).build(),
        ],
    );
    println!(
        "winternitz advance + withdraw: {} CUs",
        result.compute_units_consumed
    );
}

/// Signs the advance of `account` (at `nonce`) with `key`, naming `next_key`,
/// and runs it. Returns the result, the account afterwards and the new nonce.
fn advance_with(
    key: &hazmat::SecretKey,
    state: &mut u64,
    identity: &[u8],
    account: &Account,
    nonce: &[u8; 32],
    next_key: &[u8],
) -> (TransactionProgramResult, Account, [u8; 32]) {
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key,
                ..AdvanceSigner::new(&WINTERNITZ, identity)
            },
            *nonce,
        )],
        &[],
        &[],
        None,
        None,
    );
    let signature = key
        .sign_at(
            0,
            &crate::common::signed_hash(&message),
            crate::rotation::fill(state),
        )
        .unwrap();
    let advance = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key,
                ..AdvanceSigner::new(&WINTERNITZ, identity)
            },
            signature.as_bytes(),
        )],
        None,
    );
    // The account is named by the first key, whichever key it holds now.
    let (vector, _) = find_vector_pda(&WINTERNITZ, identity);
    let result = process_transaction(
        &mollusk(),
        &advance.iter().collect::<Vec<_>>(),
        &[(vector, account.clone())],
        &[],
    );
    let after = result.resulting_accounts[0].1.clone();
    (result.program_result, after, message)
}

/// Known limitation: the program only checks that the next key differs from
/// the current one, so A -> B -> A is accepted and A signs again. The signer
/// must never rotate back to a key it has used.
#[test]
fn rotating_back_to_an_old_key_is_accepted_and_the_signer_must_prevent_it() {
    let mut state = 5;
    let a = hazmat::SecretKey::generate(crate::rotation::fill(&mut state)).unwrap();
    let b = hazmat::SecretKey::generate(crate::rotation::fill(&mut state)).unwrap();
    let a_key = a.verifying_key().to_bytes();
    let b_key = b.verifying_key().to_bytes();
    let identity = a_key;
    let account = build_vector_account(NONCE, &WINTERNITZ, &identity, rent(), &identity);

    let (result, account, nonce) =
        advance_with(&a, &mut state, &identity, &account, &NONCE, &b_key);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], b_key);
    let (result, account, nonce) =
        advance_with(&b, &mut state, &identity, &account, &nonce, &a_key);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], a_key);
    // A, which signed once already, is the current key again and signs a
    // second time, naming B.
    let (result, account, _) = advance_with(&a, &mut state, &identity, &account, &nonce, &b_key);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], b_key);
}

/// A `next_key` or signature of the wrong length is refused: the next key
/// is as long as the identity, so a byte more or less of either leaves a
/// signature of the wrong length.
#[test]
fn wrong_length_next_key_or_signature_is_refused() {
    let mut state = 6;
    let key = hazmat::SecretKey::generate(crate::rotation::fill(&mut state)).unwrap();
    let identity = key.verifying_key().to_bytes();
    let next_key = [7; 41];
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&WINTERNITZ, &identity);
    let account = build_vector_account(NONCE, &WINTERNITZ, &identity, rent(), &identity);
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&WINTERNITZ, &identity)
            },
            NONCE,
        )],
        &[],
        &[],
        None,
        None,
    );
    let signature = key
        .sign_at(
            0,
            &crate::common::signed_hash(&message),
            crate::rotation::fill(&mut state),
        )
        .unwrap();
    let advance = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&WINTERNITZ, &identity)
            },
            signature.as_bytes(),
        )],
        None,
    );
    // A `Verify` is `[1, next_key, signature]`.
    let key_end = 1 + next_key.len();
    for edit in 0..4 {
        let mut invalid = advance[0].clone();
        match edit {
            0 => drop(invalid.data.remove(key_end - 1)),
            1 => invalid.data.insert(key_end, 0),
            2 => drop(invalid.data.pop()),
            _ => invalid.data.push(0),
        }
        process_transaction(
            &mollusk,
            &[&invalid, &advance[1]],
            &[(vector, account.clone())],
            &[
                Check::err(ProgramError::InvalidInstructionData),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}

/// Without a next key the account would keep its one-time key, which would
/// sign again: the verifier refuses a `Verify` that carries none, though the
/// signature over that message is the key's.
#[test]
fn a_verify_without_a_next_key_is_refused() {
    let mut state = 8;
    let key = hazmat::SecretKey::generate(crate::rotation::fill(&mut state)).unwrap();
    let identity = key.verifying_key().to_bytes();
    let (vector, _) = find_vector_pda(&WINTERNITZ, &identity);
    let account = build_vector_account(NONCE, &WINTERNITZ, &identity, rent(), &identity);
    let message = advance_message(
        &[(AdvanceSigner::new(&WINTERNITZ, &identity), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let signature = key
        .sign_at(
            0,
            &crate::common::signed_hash(&message),
            crate::rotation::fill(&mut state),
        )
        .unwrap();
    let advance = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner::new(&WINTERNITZ, &identity),
            signature.as_bytes(),
        )],
        None,
    );
    assert_eq!(advance[0].data[0], 0);
    process_transaction(
        &mollusk(),
        &advance.iter().collect::<Vec<_>>(),
        &[(vector, account.clone())],
        &[
            Check::err(ProgramError::InvalidInstructionData),
            Check::account(&vector).data(&account.data).build(),
        ],
    );
}

/// `Initialize` stores a key as given. One of another length gets an
/// account, which its verifier cannot read: it never signs.
#[test]
fn an_account_of_a_key_of_another_length_never_signs() {
    for length in [40, 42] {
        let identity = vec![1; length];
        let (vector, _) = find_vector_pda(&WINTERNITZ, &identity);
        let account = build_vector_account(NONCE, &WINTERNITZ, &identity, rent(), &identity);
        let advance = create_advance_instructions(
            &[0; 32],
            &[(
                AdvanceSigner {
                    next_key: &vec![2; length],
                    ..AdvanceSigner::new(&WINTERNITZ, &identity)
                },
                &[0; winternitz::SIGNATURE_LEN],
            )],
            None,
        );
        process_transaction(
            &mollusk(),
            &advance.iter().collect::<Vec<_>>(),
            &[(vector, account.clone())],
            &[
                Check::err(ProgramError::InvalidAccountData),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}
