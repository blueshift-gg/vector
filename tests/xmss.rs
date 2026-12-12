//! Exercise the linked XMSS verifier through Vector's SBF authorization flow.

use mollusk_svm::result::types::TransactionProgramResult;
use mollusk_svm::{program::keyed_account_for_system_program, result::Check};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_initialize_instruction,
    create_passthrough_instruction, create_withdraw_subinstruction, find_vector_pda, AdvanceSigner,
    PassthroughSigner, VectorAccount, ID as PROGRAM_ID,
};
use solana_xmss::{self as xmss, hazmat};
use vector_xmss::XmssError;

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mollusk, process_transaction, refs,
    NONCE,
};
use crate::keys::{xmss_identity, xmss_next_key, XMSS};

/// Where the key starts in the account: after the header.
const KEY: usize = VectorAccount::HEADER_LEN;

/// Rent for an XMSS account.
fn rent() -> u64 {
    mollusk()
        .sysvars
        .rent
        .minimum_balance(account_len(&[0; xmss::PUBLIC_KEY_LEN + 4]))
}

#[test]
fn initialize_checks_pda() {
    let mollusk = mollusk();
    let public_key = core::array::from_fn(|i| i as u8);
    let identity = xmss_identity(&public_key);
    let (system, system_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let (vector, bump) = find_vector_pda(&XMSS, &identity);
    // Shared with sdk/ts/test/xmss.test.ts.
    assert_eq!(
        vector.to_string(),
        "GFkLBSuwd7s57X6rcsz4Y5Xh2Ew66CK7cQxKvX9yvyYX"
    );
    assert_eq!(bump, 254);
    let receiver = Address::new_from_array([9; 32]);
    let withdraw = create_withdraw_subinstruction(&XMSS, &identity, &receiver, 1234);
    let passthrough =
        create_passthrough_instruction(&[PassthroughSigner::vector(&XMSS, &identity)], &[withdraw]);
    assert_eq!(
        advance_message(
            &[(
                AdvanceSigner {
                    next_key: &xmss_next_key(&[7; 41], 0),
                    ..AdvanceSigner::new(&XMSS, &identity)
                },
                NONCE
            )],
            &[],
            &[passthrough],
            None,
            None
        ),
        [
            27, 77, 220, 94, 248, 253, 52, 35, 248, 119, 103, 241, 104, 35, 201, 213, 46, 191, 189,
            147, 203, 156, 199, 156, 181, 141, 241, 91, 140, 64, 205, 57
        ],
    );
    let accounts = [
        (payer, Account::new(1_000_000_000, 0, &system)),
        (vector, Account::default()),
        (system, system_account),
        (
            XMSS,
            mollusk_svm::program::create_program_account_loader_v3(&XMSS),
        ),
    ];
    let initialize = create_initialize_instruction(&payer, &XMSS, &xmss_identity(&public_key));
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
        &solana_vector_sdk::vector_seed(&XMSS, &identity)
    );
    assert_eq!(&stored[64..96], XMSS.as_ref());
    let (_, system_bump) = solana_vector_sdk::find_system_pda(&vector);
    assert_eq!(stored[104..112], [bump, system_bump, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&stored[KEY..], &identity);

    let mut wrong_pda = initialize;
    let other = Address::new_unique();
    wrong_pda.accounts[1].pubkey = other;
    let mut wrong_accounts = accounts;
    wrong_accounts[1].0 = other;
    mollusk.process_and_validate_instruction(
        &wrong_pda,
        &wrong_accounts,
        &[Check::err(ProgramError::InvalidSeeds)],
    );
}

#[test]
fn advance_rejects_replay_wrong_key_and_malformed_signatures() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = xmss_identity(&public_key);
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let account = build_vector_account(NONCE, &XMSS, &identity, rent(), &identity);
    // The same key next keeps it: leaf 0 signs, so leaf 1 is the lowest
    // that may sign next.
    let next = xmss_next_key(&public_key, signer.next_leaf() + 1);
    let message = advance_message(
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
        None,
    );
    let signature = signer.sign(&crate::common::signed_hash(&message)).unwrap();
    let advance = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next,
                ..AdvanceSigner::new(&XMSS, &identity)
            },
            signature.as_bytes(),
        )],
        None,
    );
    let expected =
        expected_advanced_data(message, &XMSS, &identity, &xmss_next_key(&public_key, 1));
    let result = process_transaction(
        &mollusk,
        &refs(&advance),
        &[(vector, account.clone())],
        &[
            Check::success(),
            Check::account(&vector).data(&expected).build(),
        ],
    );
    println!("xmss advance: {} CUs", result.compute_units_consumed);

    // Its leaf has signed, so the same signature cannot land again.
    let mut advanced = account.clone();
    advanced.data = expected.clone();
    process_transaction(
        &mollusk,
        &refs(&advance),
        &[(vector, advanced)],
        &[
            Check::err(XmssError::LeafUsed.into()),
            Check::account(&vector).data(&expected).build(),
        ],
    );

    // The nonce, the key, and the leaf counter's high byte.
    for (offset, error) in [
        (0, ProgramError::MissingRequiredSignature),
        (KEY, ProgramError::MissingRequiredSignature),
        (account.data.len() - 1, XmssError::LeafUsed.into()),
    ] {
        let mut changed = account.clone();
        changed.data[offset] ^= 1;
        process_transaction(
            &mollusk,
            &refs(&advance),
            &[(vector, changed.clone())],
            &[
                Check::err(error),
                Check::account(&vector).data(&changed.data).build(),
            ],
        );
    }

    let mut tampered = signature.to_bytes();
    tampered[xmss::SIGNATURE_LEN - 1] ^= 1;
    let mut out_of_range = signature.to_bytes();
    out_of_range[..4].copy_from_slice(&xmss::LEAVES.to_be_bytes());
    for (bytes, error) in [
        (tampered.as_slice(), ProgramError::MissingRequiredSignature),
        (
            out_of_range.as_slice(),
            ProgramError::MissingRequiredSignature,
        ),
        (
            &signature.as_bytes()[..xmss::SIGNATURE_LEN - 1],
            ProgramError::InvalidInstructionData,
        ),
    ] {
        let invalid = create_advance_instructions(
            &message,
            &[(
                AdvanceSigner {
                    next_key: &next,
                    ..AdvanceSigner::new(&XMSS, &identity)
                },
                bytes,
            )],
            None,
        );
        process_transaction(
            &mollusk,
            &refs(&invalid),
            &[(vector, account.clone())],
            &[
                Check::err(error),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}

#[test]
fn advance_binds_and_authorizes_withdrawal() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = xmss_identity(&public_key);
    // Abandoned authorizations spend leaves even when no transaction lands.
    signer.sign(&[0; 32]).unwrap();

    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let rent = rent();
    let account = build_vector_account(NONCE, &XMSS, &identity, rent + 5_000_000, &identity);
    let receiver = Address::new_unique();
    let accounts = [
        (vector, account.clone()),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    let withdraw = create_withdraw_subinstruction(&XMSS, &identity, &receiver, 3_000_000);
    let passthrough =
        create_passthrough_instruction(&[PassthroughSigner::vector(&XMSS, &identity)], &[withdraw]);
    // The advance names the leaf after the one that signs it.
    let next = xmss_next_key(&public_key, signer.next_leaf() + 1);
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next,
                ..AdvanceSigner::new(&XMSS, &identity)
            },
            NONCE,
        )],
        &[],
        std::slice::from_ref(&passthrough),
        None,
        None,
    );
    let signature = signer.sign(&crate::common::signed_hash(&message)).unwrap();
    assert_eq!(signature.leaf(), 1);
    let advance = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next,
                ..AdvanceSigner::new(&XMSS, &identity)
            },
            signature.as_bytes(),
        )],
        None,
    );

    // The signature must bind the downstream action, not just the nonce.
    let changed_withdraw = create_withdraw_subinstruction(&XMSS, &identity, &receiver, 4_000_000);
    let changed = create_passthrough_instruction(
        &[PassthroughSigner::vector(&XMSS, &identity)],
        &[changed_withdraw],
    );
    process_transaction(
        &mollusk,
        &[&advance[0], &advance[1], &changed],
        &accounts,
        &[
            Check::err(ProgramError::MissingRequiredSignature),
            Check::account(&vector).data(&account.data).build(),
        ],
    );

    // Leaf 0 was abandoned and leaf 1 signed: a signer may skip leaves.
    let expected =
        expected_advanced_data(message, &XMSS, &identity, &xmss_next_key(&public_key, 2));
    process_transaction(
        &mollusk,
        &[&advance[0], &advance[1], &passthrough],
        &accounts,
        &[
            Check::success(),
            Check::account(&vector).data(&expected).build(),
            Check::account(&vector).lamports(rent + 2_000_000).build(),
            Check::account(&receiver).lamports(4_000_000).build(),
        ],
    );
}

/// Signs `leaf` of `key` over the advance of `account` (at `nonce`) naming
/// `next` as what it holds after, and runs it. Returns the result, the
/// account afterwards and the new nonce.
fn advance_at(
    key: &hazmat::SecretKey,
    state: &mut u64,
    identity: &[u8],
    leaf: u32,
    account: &Account,
    nonce: &[u8; 32],
    next: (&[u8; 41], u32),
) -> (TransactionProgramResult, Account, [u8; 32]) {
    let next = xmss_next_key(next.0, next.1);
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next,
                ..AdvanceSigner::new(&XMSS, identity)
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
            leaf,
            &crate::common::signed_hash(&message),
            crate::rotation::fill(state),
        )
        .unwrap();
    let advance = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next,
                ..AdvanceSigner::new(&XMSS, identity)
            },
            signature.as_bytes(),
        )],
        None,
    );
    // The account is named by the first key, whichever key it holds now.
    let (vector, _) = find_vector_pda(&XMSS, identity);
    let result = process_transaction(
        &mollusk(),
        &refs(&advance),
        &[(vector, account.clone())],
        &[],
    );
    let after = result.resulting_accounts[0].1.clone();
    (result.program_result, after, message)
}

const LEAF_USED: TransactionProgramResult =
    TransactionProgramResult::Failure(0, ProgramError::Custom(XmssError::LeafUsed as u32));

/// Known limitation: the verifier only checks that another key starts at
/// leaf 0, so A -> B -> A is accepted and A's leaf counter starts again at
/// 0. A's used leaves can sign a second time; the signer must never rotate
/// back to a key it has used.
#[test]
fn rotating_back_to_an_old_key_reopens_its_leaves_and_the_signer_must_prevent_it() {
    let mut state = 3;
    let a = hazmat::SecretKey::generate(crate::rotation::fill(&mut state)).unwrap();
    let b = hazmat::SecretKey::generate(crate::rotation::fill(&mut state)).unwrap();
    let a_key = a.verifying_key().to_bytes();
    let b_key = b.verifying_key().to_bytes();
    let identity = xmss_identity(&a_key);
    let rent = rent();
    let account = build_vector_account(NONCE, &XMSS, &identity, rent, &identity);
    let mut advance = |key, leaf, account: &Account, nonce, next| {
        advance_at(key, &mut state, &identity, leaf, account, nonce, next)
    };

    // A signs leaf 0, naming B.
    let (result, account, nonce) = advance(&a, 0, &account, &NONCE, (&b_key, 0));
    assert_eq!(result, TransactionProgramResult::Success);
    // B signs leaf 0, naming A again: accepted.
    let (result, account, nonce) = advance(&b, 0, &account, &nonce, (&a_key, 0));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], xmss_next_key(&a_key, 0));
    // Leaf 0 of A signs again: it is open once more.
    let (result, account, nonce) = advance(&a, 0, &account, &nonce, (&a_key, 1));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], xmss_next_key(&a_key, 1));
    // Only now is leaf 0 used up again.
    let (result, after, _) = advance(&a, 0, &account, &nonce, (&a_key, 1));
    assert_eq!(result, LEAF_USED);
    assert_eq!(after, account);
}

#[test]
fn skipped_leaves_may_sign_but_never_a_lower_one() {
    let mut state = 4;
    let key = hazmat::SecretKey::generate(crate::rotation::fill(&mut state)).unwrap();
    let key_bytes = key.verifying_key().to_bytes();
    let identity = xmss_identity(&key_bytes);
    let rent = rent();
    let account = build_vector_account(NONCE, &XMSS, &identity, rent, &identity);
    let mut advance = |leaf, account: &Account, nonce| {
        let next = (&key_bytes, leaf + 1);
        advance_at(&key, &mut state, &identity, leaf, account, nonce, next)
    };

    // Leaf 5 first, with the counter at 0.
    let (result, account, nonce) = advance(5, &account, &NONCE);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], xmss_next_key(&key_bytes, 6));
    // Leaf 3 was skipped and is gone for good.
    let (result, after, _) = advance(3, &account, &nonce);
    assert_eq!(result, LEAF_USED);
    assert_eq!(after, account);
    // Leaf 6 is the lowest open leaf.
    let (result, account, _) = advance(6, &account, &nonce);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], xmss_next_key(&key_bytes, 7));
}

#[test]
fn tampered_signature_fields_are_rejected_and_leave_the_account_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = xmss_identity(&public_key);
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let rent = rent();
    // Leaf 0 is abandoned, so the counter is 1 and the signature is leaf 1.
    signer.sign(&[0; 32]).unwrap();
    let stored = xmss_next_key(&public_key, 1);
    let account = build_vector_account(NONCE, &XMSS, &identity, rent, &stored);
    let next = xmss_next_key(&public_key, 2);
    let message = advance_message(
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
        None,
    );
    let signature = signer
        .sign(&crate::common::signed_hash(&message))
        .unwrap()
        .to_bytes();
    assert_eq!(signature[..4], 1u32.to_be_bytes());

    // The leaf is a big-endian u32 first, then the 21-byte salt, then the
    // chains, then the authentication path.
    for (offset, error) in [
        // Leaf 1 -> 0: below the counter.
        (3, XmssError::LeafUsed.into()),
        // Leaf 1 -> 3: above the counter, but not the leaf that signed.
        (3 + 0x100, ProgramError::MissingRequiredSignature),
        // Leaf 1 -> 2^24 + 1 and 257: out of the tree.
        (0, ProgramError::MissingRequiredSignature),
        (2, ProgramError::MissingRequiredSignature),
        // The salt.
        (4, ProgramError::MissingRequiredSignature),
        (24, ProgramError::MissingRequiredSignature),
        // The first and the last byte of the authentication path.
        (
            xmss::SIGNATURE_LEN - 8 * 23,
            ProgramError::MissingRequiredSignature,
        ),
        (
            xmss::SIGNATURE_LEN - 1,
            ProgramError::MissingRequiredSignature,
        ),
    ] {
        let mut tampered = signature;
        match offset {
            // Leaf 1 -> 3 by changing its low byte.
            0x103 => tampered[3] ^= 2,
            _ => tampered[offset] ^= 1,
        }
        let advance = create_advance_instructions(
            &message,
            &[(
                AdvanceSigner {
                    next_key: &next,
                    ..AdvanceSigner::new(&XMSS, &identity)
                },
                &tampered,
            )],
            None,
        );
        process_transaction(
            &mollusk,
            &refs(&advance),
            &[(vector, account.clone())],
            &[
                Check::err(error),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}

/// A `next_key` or signature of the wrong length is refused: the next key
/// is as long as the identity, so a byte more or less of either leaves a
/// signature of the wrong length.
#[test]
fn wrong_length_next_key_or_signature_is_invalid_instruction_data() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = xmss_identity(&public_key);
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let account = build_vector_account(NONCE, &XMSS, &identity, rent(), &identity);
    let next = xmss_next_key(&public_key, 1);
    let message = advance_message(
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
        None,
    );
    let signature = signer.sign(&crate::common::signed_hash(&message)).unwrap();
    let advance = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next,
                ..AdvanceSigner::new(&XMSS, &identity)
            },
            signature.as_bytes(),
        )],
        None,
    );
    // A `Verify` is `[1, next_key, signature]`.
    let key_end = 1 + next.len();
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

/// Without a next identity the leaf counter would not move, and the leaf
/// would sign again: the verifier refuses a `Verify` that carries none,
/// though the signature over that message is the key's.
#[test]
fn a_verify_without_a_next_key_is_refused() {
    let mut state = 9;
    let key = hazmat::SecretKey::generate(crate::rotation::fill(&mut state)).unwrap();
    let identity = xmss_identity(&key.verifying_key().to_bytes());
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let account = build_vector_account(NONCE, &XMSS, &identity, rent(), &identity);
    let message = advance_message(
        &[(AdvanceSigner::new(&XMSS, &identity), NONCE)],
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
        &[(AdvanceSigner::new(&XMSS, &identity), signature.as_bytes())],
        None,
    );
    assert_eq!(advance[0].data[0], 0);
    process_transaction(
        &mollusk(),
        &refs(&advance),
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
    for length in [44, 46] {
        let identity = vec![0; length];
        let (vector, _) = find_vector_pda(&XMSS, &identity);
        let account = build_vector_account(NONCE, &XMSS, &identity, rent(), &identity);
        let advance = create_advance_instructions(
            &[0; 32],
            &[(
                AdvanceSigner {
                    next_key: &vec![0; length],
                    ..AdvanceSigner::new(&XMSS, &identity)
                },
                &[0; xmss::SIGNATURE_LEN],
            )],
            None,
        );
        process_transaction(
            &mollusk(),
            &refs(&advance),
            &[(vector, account.clone())],
            &[
                Check::err(ProgramError::InvalidAccountData),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}
