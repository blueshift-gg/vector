//! One program serves every scheme, and knows none of them: an account
//! names its verifier, and its address commits to it.

use crate::keys::Owner;
use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check, ProgramResult},
};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_account_info::MAX_PERMITTED_DATA_INCREASE;
use solana_address::Address;
use solana_program_error::ProgramError;
use solana_system_interface::instruction::transfer;
use vector_signer::{
    create_withdraw_instruction, find_system_pda, find_vector_pda, NonceAccount, VectorAccount,
    VectorError, ID as PROGRAM_ID, MAX_PASSTHROUGH_SIGNERS,
};
use vector_testing::AnyKey;

use crate::common::{
    account_len, advance, build_vector_account, mollusk, passthrough, process_transaction, NONCE,
};
use crate::keys::{
    mutable_len, signature_len, ED25519, EIP191, FALCON512, FALCON512_IDENTITY_LEN,
    FALCON512_PUBLIC_KEY_LEN, MLDSA44, MLDSA44_IDENTITY_LEN, SECP256K1, WINTERNITZ, XMSS,
    XMSS_PUBLIC_KEY_LEN,
};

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

/// A signer with `KEY`. No signature of it is ever read.
fn signer(verifier: &Address) -> Owner<'static> {
    let key = AnyKey {
        mutable_len: mutable_len(verifier),
        ..AnyKey::new(*verifier, &KEY, 0)
    };
    Owner::new(key, |_| Ok(vec![]))
}

/// `Initialize` of `KEY` under `verifier`.
fn initialize(verifier: &Address) -> mollusk_svm::result::InstructionResult {
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let initialize = signer(verifier).account.initialize(&payer).remove(0);
    mollusk().process_instruction(
        &initialize,
        &[
            (payer, Account::new(1_000_000_000, 0, &system_program)),
            (initialize.accounts[1].pubkey, Account::default()),
            (system_program, system_program_account),
            (
                *verifier,
                mollusk_svm::program::create_program_account_loader_v3(verifier),
            ),
        ],
    )
}

/// The program stores any key as given, for any verifier that adds nothing
/// to it, and the address is the one the two make. ML-DSA-44's reads the
/// key to expand it, and refuses one that is no key of its own.
#[test]
fn initialize_stores_the_verifier_and_the_identity() {
    for (_, verifier) in &SCHEMES {
        let (vector, bump) = find_vector_pda(verifier, &KEY);
        let result = initialize(verifier);
        if *verifier == MLDSA44 {
            assert_eq!(
                result.program_result,
                ProgramResult::Failure(ProgramError::InvalidAccountData)
            );
            continue;
        }
        assert_eq!(result.program_result, ProgramResult::Success);

        let account = result.get_account(&vector).unwrap();
        assert_eq!(account.owner, PROGRAM_ID);
        assert_eq!(account.data.len(), account_len(&KEY));
        let (_, system_bump) = find_system_pda(&vector);
        assert_eq!(
            account.data[32..64],
            Sha256::digest([verifier.as_ref(), &KEY].concat())[..]
        );
        assert_eq!(&account.data[64..96], verifier.as_ref());
        assert_eq!(
            account.data[104..112],
            [
                [bump, system_bump, KEY.len() as u8, 0],
                [mutable_len(verifier).to_le_bytes(), [0, 0]]
                    .concat()
                    .try_into()
                    .unwrap()
            ]
            .concat()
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
        .map(|(_, verifier)| find_vector_pda(verifier, &KEY).0)
        .collect();
    addresses.sort();
    addresses.dedup();
    assert_eq!(addresses.len(), SCHEMES.len());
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
    let mut signer = signer(&ED25519);
    let advance = advance(&mut [signer.at(NONCE)], &[]).instructions.remove(1);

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
        let result = process_transaction(&mollusk, [&before, &advance], &accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(1, error)
        );
    }

    // Nor does a passthrough act for a zeroed account.
    let zeroed = Account::new(10_000_000, account_len(&KEY), &PROGRAM_ID);
    let withdraw = create_withdraw_instruction(&vector, &to, 1);
    mollusk.process_and_validate_instruction(
        &passthrough(&mut [signer.at(NONCE)], &[withdraw]),
        &[(vector, zeroed), (to, Account::default())],
        &[Check::err(VectorError::NotAdvanced.into())],
    );
}

/// The TypeScript SDK types these numbers and addresses by hand, and its
/// tests check them against this fixture. `idl.json` has the rest.
#[test]
fn the_program_fixture_is_the_programs() {
    let verifiers = SCHEMES
        .map(|(name, verifier)| format!(r#"    "{name}": "{}""#, verifier))
        .join(",\n");
    let numbers = [
        ("headerLen", VectorAccount::HEADER_LEN),
        ("nonceAccountLen", NonceAccount::LEN),
        ("maxDataIncrease", MAX_PERMITTED_DATA_INCREASE),
        ("maxPassthroughSigners", MAX_PASSTHROUGH_SIGNERS),
        ("mldsa44IdentityLen", MLDSA44_IDENTITY_LEN),
        ("falcon512PublicKeyLen", FALCON512_PUBLIC_KEY_LEN),
        ("falcon512IdentityLen", FALCON512_IDENTITY_LEN),
        ("xmssPublicKeyLen", XMSS_PUBLIC_KEY_LEN),
        ("xmssLeaves", solana_xmss::LEAVES as usize),
        ("winternitzMutableLen", mutable_len(&WINTERNITZ).into()),
        ("xmssMutableLen", mutable_len(&XMSS).into()),
    ]
    .map(|(name, number)| (name.to_string(), number))
    .into_iter()
    .chain(
        SCHEMES.map(|(name, verifier)| (format!("{name}SignatureLen"), signature_len(&verifier))),
    )
    .map(|(name, number)| format!(r#"  "{name}": {number}"#))
    .collect::<Vec<_>>()
    .join(",\n");
    let expected = format!("{{\n{numbers},\n  \"verifiers\": {{\n{verifiers}\n  }}\n}}\n");
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/program.json"
    ))
    .unwrap();
    assert_eq!(fixture, expected);
}
