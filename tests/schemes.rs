//! One program serves every scheme, and knows none of them: an account
//! names its verifier, and its address commits to it.

use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check, ProgramResult},
};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use solana_system_interface::instruction::transfer;
use vector_core::{
    create_advance_instructions, create_initialize_instruction, create_passthrough_instruction,
    find_system_pda, find_vector_pda, vector_seed, AdvanceSigner, NonceAccount, PassthroughSigner,
    VectorAccount, VectorError, CLOSE_DISCRIMINATOR, CLOSE_NONCE_DISCRIMINATOR, ED25519, EIP191,
    FALCON512, FALCON512_PUBLIC_KEY_LEN, FALCON512_SIGNATURE_LEN, INITIALIZE_DISCRIMINATOR,
    INITIALIZE_NONCE_DISCRIMINATOR, MAX_PASSTHROUGH_SIGNERS, MAX_PERMITTED_DATA_INCREASE, MLDSA44,
    MLDSA44_IDENTITY_LEN, PROGRAM_ID, SECP256K1, WINTERNITZ, XMSS, XMSS_PUBLIC_KEY_LEN,
};

use crate::common::{account_len, build_vector_account, mollusk, process_transaction, NONCE};

const KEY: [u8; 32] = [7; 32];

/// Every scheme, by the name the fixture gives its verifier.
const SCHEMES: [(&str, Address); 7] = [
    ("ed25519", ED25519),
    ("mldsa44", MLDSA44),
    ("falcon512", FALCON512),
    ("secp256k1", SECP256K1),
    ("eip191", EIP191),
    ("winternitz", WINTERNITZ),
    ("xmss", XMSS),
];

/// `Initialize` of `KEY` under `scheme`, on the account at `address`.
fn initialize(
    scheme: &Address,
    address: Option<Address>,
) -> mollusk_svm::result::InstructionResult {
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let mut initialize = create_initialize_instruction(&payer, scheme, &KEY);
    if let Some(address) = address {
        initialize.accounts[1].pubkey = address;
    }
    mollusk().process_instruction(
        &initialize,
        &[
            (payer, Account::new(1_000_000_000, 0, &system_program)),
            (initialize.accounts[1].pubkey, Account::default()),
            (system_program, system_program_account),
        ],
    )
}

/// The program stores any identity as given, for any verifier, and the
/// address is the one the two make.
#[test]
fn initialize_stores_the_verifier_and_the_identity() {
    for (_, scheme) in &SCHEMES {
        let (vector, bump) = find_vector_pda(scheme, &KEY);
        let result = initialize(scheme, None);
        assert_eq!(result.program_result, ProgramResult::Success);

        let account = result.get_account(&vector).unwrap();
        assert_eq!(account.owner, PROGRAM_ID);
        assert_eq!(account.data.len(), account_len(&KEY));
        let (_, system_bump) = find_system_pda(&vector);
        assert_eq!(account.data[32..64], vector_seed(scheme, &KEY));
        assert_eq!(&account.data[64..96], scheme.as_ref());
        assert_eq!(
            account.data[104..112],
            [bump, system_bump, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(account.data[VectorAccount::HEADER_LEN..], KEY);
    }
}

/// One key under two verifiers is two accounts: a verifier can only speak
/// for the accounts that name it.
#[test]
fn the_address_commits_to_the_verifier() {
    let mut addresses: Vec<Address> = SCHEMES
        .iter()
        .map(|(_, scheme)| find_vector_pda(scheme, &KEY).0)
        .collect();
    addresses.sort();
    addresses.dedup();
    assert_eq!(addresses.len(), SCHEMES.len());
}

/// The zero address verifies nothing, and marks an account that is not a
/// vector account.
#[test]
fn initialize_refuses_the_zero_verifier() {
    let scheme = Address::default();
    assert_eq!(
        initialize(&scheme, None).program_result,
        ProgramResult::Failure(ProgramError::InvalidInstructionData)
    );
    // And data too short to name a verifier.
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let mut short = create_initialize_instruction(&payer, &ED25519, &[]);
    short.data.pop();
    let result = mollusk().process_instruction(
        &short,
        &[
            (payer, Account::new(1_000_000_000, 0, &system_program)),
            (short.accounts[1].pubkey, Account::default()),
            (system_program, system_program_account),
        ],
    );
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::InvalidInstructionData)
    );
}

/// The account of one verifier cannot be created at the address of another.
#[test]
fn initialize_refuses_another_address() {
    for address in [find_vector_pda(&FALCON512, &KEY).0, Address::new_unique()] {
        assert_eq!(
            initialize(&ED25519, Some(address)).program_result,
            ProgramResult::Failure(ProgramError::InvalidSeeds)
        );
    }
}

/// Anyone can assign a zeroed account to the program, or pass an account
/// of another program: neither is a vector account, whatever runs before
/// the `Advance` in the place of a `Verify`.
#[test]
fn advance_refuses_an_account_that_is_not_a_vector_account() {
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&ED25519, &KEY);
    let (system_program, _) = keyed_account_for_system_program();
    let (from, to) = (Address::new_unique(), Address::new_unique());
    let before = transfer(&from, &to, 1);
    let signer = AdvanceSigner::new(&ED25519, &KEY);
    let advance = create_advance_instructions(&[0; 32], &[(signer, &[])], None).remove(1);

    let mut foreign = build_vector_account(NONCE, &ED25519, &KEY, 10_000_000, &KEY);
    foreign.owner = Address::new_unique();
    for (account, error) in [
        (
            Account::new(10_000_000, VectorAccount::HEADER_LEN, &PROGRAM_ID),
            ProgramError::InvalidAccountData,
        ),
        (
            Account::new(10_000_000, account_len(&KEY), &PROGRAM_ID),
            ProgramError::InvalidAccountData,
        ),
        (
            Account::new(10_000_000, VectorAccount::HEADER_LEN - 1, &PROGRAM_ID),
            ProgramError::InvalidAccountData,
        ),
        (foreign, ProgramError::InvalidAccountOwner),
    ] {
        let accounts = [
            (vector, account),
            (from, Account::new(1_000_000_000, 0, &system_program)),
            (to, Account::new(1_000_000_000, 0, &system_program)),
        ];
        let result = process_transaction(&mollusk, &[&before, &advance], &accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(1, error)
        );
    }

    // Nor does a passthrough act for a zeroed account.
    let zeroed = Account::new(10_000_000, account_len(&KEY), &PROGRAM_ID);
    mollusk.process_and_validate_instruction(
        &create_passthrough_instruction(&[PassthroughSigner::vector(&ED25519, &KEY)], &[]),
        &[(vector, zeroed)],
        &[Check::err(VectorError::NotAdvanced.into())],
    );
}

/// The TypeScript SDK types the program's numbers by hand: the header
/// length, each verifier's address, and the error codes. The fixture is
/// what the programs say they are, and the TypeScript tests check the SDK
/// against it.
#[test]
fn the_program_fixture_is_the_programs() {
    let verifiers = SCHEMES
        .map(|(name, scheme)| format!(r#"    "{name}": "{}""#, scheme))
        .join(",\n");
    let errors = [
        VectorError::NotTopLevel,
        VectorError::NotAdvanced,
        VectorError::ForeignNonce,
        VectorError::FreshNonce,
        VectorError::FreshVector,
        VectorError::Expired,
        VectorError::ListedTwice,
    ]
    .map(|error| format!(r#"    "{error:?}": {}"#, error as u32))
    .join(",\n");
    let numbers = [
        ("headerLen", VectorAccount::HEADER_LEN),
        ("nonceAccountLen", NonceAccount::LEN),
        ("maxDataIncrease", MAX_PERMITTED_DATA_INCREASE),
        ("maxPassthroughSigners", MAX_PASSTHROUGH_SIGNERS),
        ("initializeDiscriminator", INITIALIZE_DISCRIMINATOR as usize),
        ("closeDiscriminator", CLOSE_DISCRIMINATOR as usize),
        (
            "closeNonceDiscriminator",
            CLOSE_NONCE_DISCRIMINATOR as usize,
        ),
        (
            "initializeNonceDiscriminator",
            INITIALIZE_NONCE_DISCRIMINATOR as usize,
        ),
        ("mldsa44IdentityLen", MLDSA44_IDENTITY_LEN),
        ("falcon512PublicKeyLen", FALCON512_PUBLIC_KEY_LEN),
        ("falcon512IdentityLen", vector_falcon512::IDENTITY_LEN),
        ("falcon512SignatureLen", FALCON512_SIGNATURE_LEN),
        ("xmssPublicKeyLen", XMSS_PUBLIC_KEY_LEN),
    ]
    .map(|(name, number)| format!(r#"  "{name}": {number}"#))
    .join(",\n");
    let expected = format!(
        "{{\n  \"programId\": \"{PROGRAM_ID}\",\n{numbers},\n  \"verifiers\": {{\n{verifiers}\n  }},\n  \"errors\": {{\n{errors}\n  }}\n}}\n",
    );
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/program.json"
    ))
    .unwrap();
    assert_eq!(fixture, expected);
}
