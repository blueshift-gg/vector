//! Ed25519 tests.

use ed25519_dalek::{Signer, SigningKey};
use mollusk_svm::{program::keyed_account_for_system_program, result::Check};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use vector_core::{
    advance_message, create_advance_instructions, create_close_subinstruction,
    create_initialize_ed25519, create_passthrough_instruction, create_withdraw_subinstruction,
    ed25519_pubkey, find_vector_pda, sign_advance_instructions_ed25519, signed, AdvanceSigner,
    PassthroughSigner, ED25519, PROGRAM_ID,
};

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mollusk, process_transaction,
    run_round_trip_spl, NONCE,
};

const SIGNER_PRIVKEY: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&SIGNER_PRIVKEY)
}

#[test]
fn initialize() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);

    let (system_program, system_program_account) = keyed_account_for_system_program();
    let (payer, payer_account) = (
        Address::new_unique(),
        Account::new(1_000_000_000, 0, &system_program),
    );
    let (vector, _bump) = find_vector_pda(&ED25519, &pubkey);
    let vector_account = Account::default();

    let init_ix = create_initialize_ed25519(&payer, &pubkey);

    let accounts = vec![
        (payer, payer_account),
        (vector, vector_account),
        (system_program, system_program_account),
        (
            ED25519,
            mollusk_svm::program::create_program_account_loader_v3(&ED25519),
        ),
    ];

    mollusk.process_and_validate_instruction(
        &init_ix,
        &accounts,
        &[
            Check::success(),
            Check::account(&vector)
                .owner(&PROGRAM_ID)
                .space(account_len(&pubkey))
                .build(),
        ],
    );
}

#[test]
fn advance_empty() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);

    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let vector_account = build_vector_account(
        NONCE,
        &ED25519,
        &pubkey,
        mollusk.sysvars.rent.minimum_balance(account_len(&pubkey)),
        &pubkey,
    );

    let advance_ixs = sign_advance_instructions_ed25519(&key, &NONCE, &[], &[], None, None);

    let next_nonce = advance_message(
        &[(AdvanceSigner::new(&ED25519, &pubkey), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let expected_vector_data = expected_advanced_data(next_nonce, &ED25519, &pubkey, &pubkey);

    let accounts = vec![(vector, vector_account)];

    let result = process_transaction(
        &mollusk,
        &advance_ixs.iter().collect::<Vec<_>>(),
        &accounts,
        &[
            Check::success(),
            Check::account(&vector).data(&expected_vector_data).build(),
        ],
    );
    println!("ed25519 advance: {} CUs", result.compute_units_consumed);
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);
    run_round_trip_spl(&ED25519, &pubkey, |nonce, pre, post| {
        sign_advance_instructions_ed25519(&key, nonce, pre, post, None, None)
    });
}

#[test]
fn revocation_orphans_presigned_advance() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);

    let rent_min = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let vector_account =
        build_vector_account(NONCE, &ED25519, &pubkey, rent_min + 5_000_000, &pubkey);
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(10_000_000_000, 0, &Address::default()),
    );

    // Pre-sign a normal advance at the outstanding nonce: a withdraw via
    // passthrough — the shape a custodian would hold in reserve.
    let withdraw_sub = create_withdraw_subinstruction(&ED25519, &pubkey, &eoa, 3_000_000);
    let passthrough_ix = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &pubkey)],
        &[withdraw_sub],
    );
    let presigned_ixs = sign_advance_instructions_ed25519(
        &key,
        &NONCE,
        &[],
        std::slice::from_ref(&passthrough_ix),
        None,
        None,
    );

    // Kill-switch: an inert advance signed at the same nonce, broadcast as
    // a transaction of its `Verify` and the advance, and nothing else.
    let revocation_ixs = sign_advance_instructions_ed25519(&key, &NONCE, &[], &[], None, None);
    let next_nonce = advance_message(
        &[(AdvanceSigner::new(&ED25519, &pubkey), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let expected_vector_data = expected_advanced_data(next_nonce, &ED25519, &pubkey, &pubkey);

    let revocation: Vec<_> = revocation_ixs.iter().collect();
    let result = process_transaction(
        &mollusk,
        &revocation,
        &[(vector, vector_account), (eoa, eoa_account.clone())],
        &[
            Check::success(),
            Check::account(&vector).data(&expected_vector_data).build(),
        ],
    );
    let revoked_vector = result
        .resulting_accounts
        .iter()
        .find(|(address, _)| *address == vector)
        .expect("vector exists")
        .1
        .clone();

    // The original pre-signed advance — broadcast in its committed shape —
    // is orphaned: its message recomputes against the bumped nonce.
    process_transaction(
        &mollusk,
        &presigned_ixs
            .iter()
            .chain([&passthrough_ix])
            .collect::<Vec<_>>(),
        &[(vector, revoked_vector.clone()), (eoa, eoa_account)],
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );

    // Replaying the revocation fails the same way: it too was signed at
    // the consumed nonce.
    process_transaction(
        &mollusk,
        &revocation,
        &[(vector, revoked_vector)],
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );
}

#[test]
fn close_via_advance() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);

    let vector_lamports = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let vector_account = build_vector_account(NONCE, &ED25519, &pubkey, vector_lamports, &pubkey);

    let eoa_starting_lamports = 10_000_000_000_u64;
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(eoa_starting_lamports, 0, &Address::default()),
    );

    // The close runs inside a passthrough that follows advance. advance's
    // message commits to the passthrough's bytes via post_instructions.
    let close_sub = create_close_subinstruction(&ED25519, &pubkey, &eoa);
    let passthrough_ix = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &pubkey)],
        &[close_sub],
    );
    let advance_ixs = sign_advance_instructions_ed25519(
        &key,
        &NONCE,
        &[],
        std::slice::from_ref(&passthrough_ix),
        None,
        None,
    );

    let accounts = vec![(vector, vector_account), (eoa, eoa_account)];

    process_transaction(
        &mollusk,
        &advance_ixs
            .iter()
            .chain([&passthrough_ix])
            .collect::<Vec<_>>(),
        &accounts,
        &[
            Check::success(),
            // Empty and the System program's: no longer an account of Vector's.
            Check::account(&vector)
                .lamports(0)
                .space(0)
                .owner(&Address::default())
                .build(),
            Check::account(&eoa)
                .lamports(eoa_starting_lamports + vector_lamports)
                .build(),
        ],
    );
}

#[test]
fn withdraw_via_advance() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);

    let rent_min = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let starting_vector_lamports = rent_min + 5_000_000;
    let withdraw_amount = 3_000_000u64;

    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let vector_account =
        build_vector_account(NONCE, &ED25519, &pubkey, starting_vector_lamports, &pubkey);

    let eoa_starting_lamports = 10_000_000_000_u64;
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(eoa_starting_lamports, 0, &Address::default()),
    );

    let withdraw_sub = create_withdraw_subinstruction(&ED25519, &pubkey, &eoa, withdraw_amount);
    let passthrough_ix = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &pubkey)],
        &[withdraw_sub],
    );
    let advance_ixs = sign_advance_instructions_ed25519(
        &key,
        &NONCE,
        &[],
        std::slice::from_ref(&passthrough_ix),
        None,
        None,
    );

    let accounts = vec![(vector, vector_account), (eoa, eoa_account)];

    process_transaction(
        &mollusk,
        &advance_ixs
            .iter()
            .chain([&passthrough_ix])
            .collect::<Vec<_>>(),
        &accounts,
        &[
            Check::success(),
            Check::account(&vector)
                .lamports(starting_vector_lamports - withdraw_amount)
                .build(),
            Check::account(&eoa)
                .lamports(eoa_starting_lamports + withdraw_amount)
                .build(),
        ],
    );
}

/// A fee payer that is also an account of a signed instruction is a writable
/// signer there in the instructions sysvar, so the signature has to be made
/// for that fee payer.
#[test]
fn withdraw_to_the_fee_payer() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);
    let rent_min = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let payer = Address::new_unique();
    let accounts = [
        (payer, Account::new(10_000_000_000, 0, &Address::default())),
        (
            vector,
            build_vector_account(NONCE, &ED25519, &pubkey, rent_min + 5_000_000, &pubkey),
        ),
    ];

    let withdraw = create_withdraw_subinstruction(&ED25519, &pubkey, &payer, 3_000_000);
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &pubkey)],
        &[withdraw],
    );
    let post = std::slice::from_ref(&passthrough);
    for (fee_payer, succeeds) in [(Some(&payer), true), (None, false)] {
        let mut transaction =
            sign_advance_instructions_ed25519(&key, &NONCE, &[], post, fee_payer, None);
        transaction.push(passthrough.clone());
        // The message the `Verify` names: an address with no account.
        let message = (transaction[0].accounts[1].pubkey, Account::default());
        let accounts = [&accounts[..], &[message]].concat();
        let result =
            mollusk.process_transaction_instructions(&transaction, &accounts, Some(&payer));
        assert_eq!(result.program_result.is_ok(), succeeds);
    }
}

/// Anyone can send lamports to the PDA before it exists. Short of rent, the
/// payer adds the difference; beyond it, the payer adds nothing. Either way
/// the account is created, and only once.
#[test]
fn initialize_a_funded_address() {
    let mollusk = mollusk();
    let pubkey = ed25519_pubkey(&signing_key());
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let (vector, _bump) = find_vector_pda(&ED25519, &pubkey);
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(&pubkey));
    let init_ix = create_initialize_ed25519(&payer, &pubkey);

    for at_address in [1, rent + 1] {
        let result = mollusk.process_and_validate_instruction(
            &init_ix,
            &[
                (payer, Account::new(1_000_000_000, 0, &system_program)),
                (vector, Account::new(at_address, 0, &system_program)),
                (system_program, system_program_account.clone()),
                (
                    ED25519,
                    mollusk_svm::program::create_program_account_loader_v3(&ED25519),
                ),
            ],
            &[
                Check::success(),
                Check::account(&vector)
                    .owner(&PROGRAM_ID)
                    .space(account_len(&pubkey))
                    .lamports(rent.max(at_address))
                    .build(),
            ],
        );
        println!(
            "ed25519 initialize, {at_address} lamports at the address: {} CUs",
            result.compute_units_consumed
        );

        let again = mollusk.process_instruction(&init_ix, &result.resulting_accounts);
        assert_eq!(
            again.program_result,
            mollusk_svm::result::ProgramResult::Failure(ProgramError::AccountAlreadyInitialized)
        );
        assert_eq!(again.resulting_accounts, result.resulting_accounts);
    }
}

/// Run an advance of the account that stores `stored` as its key, with
/// `signature` over the message of an empty transaction, and expect `error`.
fn refused(stored: &[u8; 32], signature: &[u8; 64], error: ProgramError) {
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&ED25519, stored);
    let account = build_vector_account(NONCE, &ED25519, stored, 10_000_000, stored);
    let message = advance_message(
        &[(AdvanceSigner::new(&ED25519, stored), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let ixs = create_advance_instructions(
        &message,
        &[(AdvanceSigner::new(&ED25519, stored), signature)],
        None,
    );
    process_transaction(
        &mollusk,
        &ixs.iter().collect::<Vec<_>>(),
        &[(vector, account)],
        &[Check::err(error)],
    );
}

/// `Initialize` stores a key as given, so the verifier is what refuses a
/// key of small order: for one, `R = identity, s = 0` satisfies the
/// verification equation whatever the message, so anyone could sign.
#[test]
fn a_small_order_key_never_verifies() {
    // The identity point as `R`, and `s = 0`.
    let mut forgery = [0u8; 64];
    forgery[0] = 1;

    let mut order_two = [0xff; 32];
    order_two[0] = 0xec;
    order_two[31] = 0x7f;
    let mut order_four = [0u8; 32];
    order_four[31] = 0x80;
    let mut identity = [0u8; 32];
    identity[0] = 1;
    // Second encodings of small-order points: `y = p` (0) and `y = p + 1`
    // (1), under both signs.
    let mut y_is_p = [0xff; 32];
    y_is_p[0] = 0xed;
    y_is_p[31] = 0x7f;
    let mut y_is_p_plus_one = y_is_p;
    y_is_p_plus_one[0] = 0xee;
    let negative = |mut key: [u8; 32]| {
        key[31] |= 0x80;
        key
    };

    for key in [
        identity,
        order_two,
        [0; 32],
        order_four,
        y_is_p,
        negative(y_is_p),
        y_is_p_plus_one,
        negative(y_is_p_plus_one),
    ] {
        refused(&key, &forgery, ProgramError::MissingRequiredSignature);
        // Nor does a real key's signature pass for it.
        let message = advance_message(
            &[(AdvanceSigner::new(&ED25519, &key), NONCE)],
            &[],
            &[],
            None,
            None,
        );
        let signature = signing_key().sign(&signed(&message)).to_bytes();
        refused(&key, &signature, ProgramError::MissingRequiredSignature);
    }
}

/// A stored key that is no point of the curve never verifies.
#[test]
fn a_key_that_is_not_a_point_never_verifies() {
    let key = (2u8..)
        .map(|y| {
            let mut key = [0u8; 32];
            key[0] = y;
            key
        })
        .find(|key| !solana_address::bytes_are_curve_point(key))
        .unwrap();
    let message = advance_message(
        &[(AdvanceSigner::new(&ED25519, &key), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let signature = signing_key().sign(&signed(&message)).to_bytes();
    refused(&key, &signature, ProgramError::MissingRequiredSignature);
    refused(&key, &[0; 64], ProgramError::MissingRequiredSignature);
}

/// An Ed25519 key never changes. A `Verify` that carries a next key, validly
/// signed, is refused by the verifier.
#[test]
fn a_next_key_is_refused() {
    let mollusk = mollusk();
    let key = signing_key();
    let pubkey = ed25519_pubkey(&key);
    let next_key = ed25519_pubkey(&SigningKey::from_bytes(&[7; 32]));
    let (vector, _) = find_vector_pda(&ED25519, &pubkey);
    let account = build_vector_account(NONCE, &ED25519, &pubkey, 10_000_000, &pubkey);
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&ED25519, &pubkey)
            },
            NONCE,
        )],
        &[],
        &[],
        None,
        None,
    );
    let signature = key.sign(&signed(&message)).to_bytes();
    let ixs = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&ED25519, &pubkey)
            },
            &signature,
        )],
        None,
    );
    process_transaction(
        &mollusk,
        &ixs.iter().collect::<Vec<_>>(),
        &[(vector, account)],
        &[Check::err(ProgramError::InvalidInstructionData)],
    );
}
