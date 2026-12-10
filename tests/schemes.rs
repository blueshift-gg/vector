//! One program serves every scheme. An account's header says which scheme
//! it belongs to, and the program routes on that.

use mollusk_svm::{program::keyed_account_for_system_program, result::ProgramResult};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use vector_adapter::{EIP191, FALCON512, SECP256K1, WINTERNITZ, XMSS};
use vector_core::{
    create_advance_instruction, create_initialize_instruction, create_initialize_mldsa44,
    create_passthrough_instruction, find_vector_pda, VectorAccount, VectorError, ED25519, MLDSA44,
};

use crate::common::{build_vector_account, mollusk, NONCE};

const KEY: [u8; 32] = [7; 32];

/// A scheme that does not exist has an address too, and nothing behind it.
/// 2, 3, 6 and 7 were schemes before their verifiers were programs.
#[test]
fn initialize_refuses_a_scheme_that_does_not_exist() {
    let mollusk = mollusk();
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let mut initialize = create_initialize_instruction(&payer, &ED25519, &KEY);
    for scheme in [0, 2, 3, 4, 6, 7, 9] {
        let (address, _) = Address::find_program_address(
            &[b"vector", &[scheme], &vector_core::vector_seed(&KEY)],
            &vector_core::PROGRAM_ID,
        );
        initialize.data[1] = scheme;
        initialize.accounts[1].pubkey = address;
        let accounts = [
            (payer, Account::new(1_000_000_000, 0, &system_program)),
            (address, Account::default()),
            (system_program, system_program_account.clone()),
        ];
        let result = mollusk.process_instruction(&initialize, &accounts);
        assert_eq!(
            result.program_result,
            ProgramResult::Failure(ProgramError::InvalidInstructionData)
        );
    }
}

/// Only ML-DSA-44 grows after its first `Initialize`, and the account's
/// header decides.
#[test]
fn an_instruction_runs_as_the_scheme_in_the_account_header() {
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&ED25519, &KEY);
    let account = build_vector_account(NONCE, &ED25519, &KEY, 10_000_000, &KEY);
    let payer = Address::new_unique();
    let mut grow = create_initialize_mldsa44(&payer, &[0; 1312])[1].clone();
    grow.accounts[1].pubkey = vector;
    let (system, system_account) = keyed_account_for_system_program();
    let result = mollusk.process_instruction(
        &grow,
        &[
            (payer, Account::new(1_000_000_000, 0, &system)),
            (vector, account.clone()),
            (system, system_account),
        ],
    );
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::InvalidAccountData)
    );

    // Anyone can assign a zeroed account to the program. It belongs to no
    // scheme, so no `Advance` lists it and nothing runs on it.
    let zeroed = Account::new(10_000_000, ED25519.account_len, &vector_core::PROGRAM_ID);
    let advance = create_advance_instruction(&ED25519, &KEY, &[0; 64]);
    for (instruction, error) in [
        (&advance, ProgramError::InvalidAccountData),
        (
            &create_passthrough_instruction(&ED25519, &KEY, &[]),
            VectorError::NotAdvanced.into(),
        ),
    ] {
        let result = mollusk.process_instruction(instruction, &[(vector, zeroed.clone())]);
        assert_eq!(result.program_result, ProgramResult::Failure(error));
    }

    // An account the program does not own has no scheme to read, and no
    // `Advance` can list it.
    let mut foreign = account;
    foreign.owner = Address::new_unique();
    let result = mollusk.process_instruction(&advance, &[(vector, foreign)]);
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::InvalidAccountOwner)
    );
}

/// The TypeScript SDK types the program's numbers by hand: the header, each
/// scheme's byte and lengths, and the error codes. The fixture is what the
/// program says they are, and the TypeScript tests check the SDK against it.
#[test]
fn the_program_fixture_is_the_programs() {
    let schemes = [
        ED25519, MLDSA44, FALCON512, SECP256K1, EIP191, WINTERNITZ, XMSS,
    ]
        .map(|scheme| {
            format!(
                r#"    {{ "id": {}, "signatureLen": {}, "identityLen": {}, "storedIdentityLen": {}, "nextKeyLen": {} }}"#,
                scheme.id,
                scheme.signature_len,
                scheme.identity_len,
                scheme.stored_identity_len,
                scheme.next_key_len,
            )
        })
        .join(",\n");
    let errors = [
        VectorError::NotTopLevel,
        VectorError::NotAdvanced,
        VectorError::ForeignNonce,
        VectorError::KeyRotates,
        VectorError::FreshNonce,
        VectorError::FreshVector,
        VectorError::Expired,
    ]
    .map(|error| format!(r#"    "{error:?}": {}"#, error as u32))
    .join(",\n");
    let expected = format!(
        "{{\n  \"headerLen\": {},\n  \"schemes\": [\n{schemes}\n  ],\n  \"errors\": {{\n{errors}\n  }}\n}}\n",
        VectorAccount::HEADER_LEN,
    );
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/program.json"
    ))
    .unwrap();
    assert_eq!(fixture, expected);
}
