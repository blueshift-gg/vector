//! Plain secp256k1 ECDSA tests.

use mollusk_svm::{program::keyed_account_for_system_program, result::Check};
use solana_account::Account;
use solana_address::Address;
use vector_core::{
    advance_message, create_close_subinstruction, create_initialize_secp256k1,
    create_passthrough_instruction, create_withdraw_subinstruction, find_vector_pda,
    secp256k1_compressed_pubkey, sign_advance_instructions_secp256k1, AdvanceSigner,
    PassthroughSigner, PROGRAM_ID, SECP256K1,
};

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mollusk, process_transaction,
    run_round_trip_spl, signing_key, NONCE,
};

#[test]
fn initialize() {
    let mollusk = mollusk();
    let key = signing_key();
    let identity = secp256k1_compressed_pubkey(&key);

    let (system_program, system_program_account) = keyed_account_for_system_program();
    let (payer, payer_account) = (
        Address::new_unique(),
        Account::new(1_000_000_000, 0, &system_program),
    );
    let (vector, _bump) = find_vector_pda(&SECP256K1, &identity);
    let vector_account = Account::default();

    let init_ix = create_initialize_secp256k1(&payer, &identity);

    let accounts = vec![
        (payer, payer_account),
        (vector, vector_account),
        (system_program, system_program_account),
        (
            SECP256K1,
            mollusk_svm::program::create_program_account_loader_v3(&SECP256K1),
        ),
    ];

    mollusk.process_and_validate_instruction(
        &init_ix,
        &accounts,
        &[
            Check::success(),
            Check::account(&vector)
                .owner(&PROGRAM_ID)
                .space(account_len(&identity))
                .build(),
        ],
    );
}

#[test]
fn advance_empty() {
    let mollusk = mollusk();
    let key = signing_key();
    let identity = secp256k1_compressed_pubkey(&key);

    let (vector, _) = find_vector_pda(&SECP256K1, &identity);
    let vector_account = build_vector_account(
        NONCE,
        &SECP256K1,
        &identity,
        mollusk.sysvars.rent.minimum_balance(account_len(&identity)),
        &identity,
    );

    let advance_ixs = sign_advance_instructions_secp256k1(&key, &NONCE, &[], &[], None, None);

    let next_nonce = advance_message(
        &[(AdvanceSigner::new(&SECP256K1, &identity), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let expected_vector_data = expected_advanced_data(next_nonce, &SECP256K1, &identity, &identity);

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
    println!("secp256k1 advance: {} CUs", result.compute_units_consumed);
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    let key = signing_key();
    let identity = secp256k1_compressed_pubkey(&key);
    run_round_trip_spl(&SECP256K1, &identity, |nonce, pre, post| {
        sign_advance_instructions_secp256k1(&key, nonce, pre, post, None, None)
    });
}

#[test]
fn close_via_advance() {
    let mollusk = mollusk();
    let key = signing_key();
    let identity = secp256k1_compressed_pubkey(&key);

    let vector_lamports = mollusk.sysvars.rent.minimum_balance(account_len(&identity));
    let (vector, _) = find_vector_pda(&SECP256K1, &identity);
    let vector_account =
        build_vector_account(NONCE, &SECP256K1, &identity, vector_lamports, &identity);

    let eoa_starting_lamports = 10_000_000_000_u64;
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(eoa_starting_lamports, 0, &Address::default()),
    );

    let close_sub = create_close_subinstruction(&SECP256K1, &identity, &eoa);
    let passthrough_ix = create_passthrough_instruction(
        &[PassthroughSigner::vector(&SECP256K1, &identity)],
        &[close_sub],
    );
    let advance_ixs = sign_advance_instructions_secp256k1(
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
            Check::account(&vector).lamports(0).build(),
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
    let identity = secp256k1_compressed_pubkey(&key);

    let rent_min = mollusk.sysvars.rent.minimum_balance(account_len(&identity));
    let starting_vector_lamports = rent_min + 5_000_000;
    let withdraw_amount = 3_000_000u64;

    let (vector, _) = find_vector_pda(&SECP256K1, &identity);
    let vector_account = build_vector_account(
        NONCE,
        &SECP256K1,
        &identity,
        starting_vector_lamports,
        &identity,
    );

    let eoa_starting_lamports = 10_000_000_000_u64;
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(eoa_starting_lamports, 0, &Address::default()),
    );

    let withdraw_sub = create_withdraw_subinstruction(&SECP256K1, &identity, &eoa, withdraw_amount);
    let passthrough_ix = create_passthrough_instruction(
        &[PassthroughSigner::vector(&SECP256K1, &identity)],
        &[withdraw_sub],
    );
    let advance_ixs = sign_advance_instructions_secp256k1(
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
