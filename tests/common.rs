//! Shared constants and helpers used by every scheme's test module.

use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program},
    result::{types::TransactionResult, Check},
    Mollusk,
};
use mollusk_svm_programs_token::token::{self, keyed_account};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_option::COption;
use solana_program_pack::Pack;
use spl_token_interface::{
    instruction::{mint_to, set_authority, AuthorityType},
    state::{Account as TokenAccount, AccountState, Mint},
};
use vector_core::{
    advance_message, create_initialize_mldsa44, create_passthrough_instruction, find_system_pda,
    find_vector_pda, vector_seed, AdvanceSigner, PassthroughSigner, VectorAccount, ED25519, EIP191,
    FALCON512, MLDSA44, MLDSA44_PUBLIC_KEY_LEN, PROGRAM_ID, SECP256K1, WINTERNITZ, XMSS,
};

/// What a key that signs 32 bytes (Winternitz, XMSS, plain secp256k1) signs
/// for `message`: the SHA-256 of `"vector:" || message`.
pub fn signed_hash(message: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(vector_core::signed(message)).into()
}

/// Initial nonce used for advance/close messages across the suite.
pub const NONCE: [u8; 32] = [0xff; 32];

/// Test secp256k1 private key (`32 zero bytes || 0x01`). Shared by every
/// secp256k1-based program test module.
pub const SECP256K1_PRIVKEY: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

/// Each verifier program, and its ELF.
const VERIFIERS: [(Address, &str); 7] = [
    (ED25519, "../target/deploy/vector_ed25519"),
    (MLDSA44, "../target/deploy/vector_mldsa44"),
    (FALCON512, "../target/deploy/vector_falcon512"),
    (SECP256K1, "../target/deploy/vector_secp256k1"),
    (EIP191, "../target/deploy/vector_eip191"),
    (WINTERNITZ, "../target/deploy/vector_winternitz"),
    (XMSS, "../target/deploy/vector_xmss"),
];

/// Construct a freshly-loaded `Mollusk` instance with the program's ELF,
/// and each verifier's.
pub fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&PROGRAM_ID, "../target/deploy/vector");
    for (verifier, elf) in VERIFIERS {
        mollusk.add_program(&verifier, elf);
    }
    mollusk
}

/// What the account created with `identity` holds after its header: the
/// identity, and for ML-DSA-44 what its verifier adds.
pub fn stored(scheme: &Address, identity: &[u8]) -> Vec<u8> {
    match *scheme == MLDSA44 {
        true => mldsa44_stored(identity.try_into().unwrap()),
        false => identity.to_vec(),
    }
}

/// What the account of an ML-DSA-44 public key holds after its header: the
/// key, and what its verifier adds to it as `Initialize` creates the
/// account.
pub fn mldsa44_stored(public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let (vector, _) = find_vector_pda(&MLDSA44, public_key);
    let result = mollusk.process_and_validate_transaction_instructions(
        &create_initialize_mldsa44(&payer, public_key),
        &[
            (payer, Account::new(10_000_000_000, 0, &system_program)),
            (vector, Account::default()),
            (system_program, system_program_account),
            (MLDSA44, create_program_account_loader_v3(&MLDSA44)),
        ],
        &[Check::success()],
        None,
    );
    let account = result.resulting_accounts[1].1.data.clone();
    account[VectorAccount::HEADER_LEN..].to_vec()
}

/// Length of the account that stores `identity` after its header.
pub fn account_len(identity: &[u8]) -> usize {
    VectorAccount::HEADER_LEN + identity.len()
}

/// Run `instructions` as one transaction and check its result. The
/// instructions sysvar then holds all of them with message-level flags, as
/// on a cluster; Mollusk's instruction chains give each instruction a sysvar
/// of its own. The fee payer is an account of none of the instructions and
/// is left out of the resulting accounts. So is the message a `Verify`
/// names, its second account: an address where no account is, which Mollusk
/// still wants one for.
pub fn process_transaction(
    mollusk: &Mollusk,
    instructions: &[&Instruction],
    accounts: &[(Address, Account)],
    checks: &[Check],
) -> TransactionResult {
    let instructions: Vec<Instruction> = instructions.iter().map(|&ix| ix.clone()).collect();
    let payer = Address::new_unique();
    let mut accounts = accounts.to_vec();
    let given = accounts.len();
    for instruction in &instructions {
        let verify = VERIFIERS
            .iter()
            .any(|(id, _)| *id == instruction.program_id);
        let message = instruction.accounts.get(1).map(|meta| meta.pubkey);
        if let Some(message) = message
            .filter(|message| verify && accounts.iter().all(|(address, _)| address != message))
        {
            accounts.push((message, Account::default()));
        }
    }
    let messages: Vec<Address> = accounts[given..].iter().map(|(key, _)| *key).collect();
    accounts.push((payer, Account::new(10_000_000_000, 0, &Address::default())));
    let mut result = mollusk.process_and_validate_transaction_instructions(
        &instructions,
        &accounts,
        checks,
        Some(&payer),
    );
    result
        .resulting_accounts
        .retain(|(key, _)| *key != payer && !messages.contains(key));
    result
}

/// The account header for `identity` at `nonce`.
fn header(nonce: [u8; 32], scheme: &Address, identity: &[u8]) -> Vec<u8> {
    let (vector, bump) = find_vector_pda(scheme, identity);
    let (_, system_bump) = find_system_pda(&vector);
    [
        &nonce[..],
        &vector_seed(scheme, identity),
        scheme.as_ref(),
        &0u64.to_le_bytes(),
        &[bump, system_bump, 0, 0, 0, 0, 0, 0],
    ]
    .concat()
}

/// Build a vector account created with `identity`. `stored_identity` is
/// what it holds after its header now: the identity, unless its key has
/// changed since.
pub fn build_vector_account(
    nonce: [u8; 32],
    scheme: &Address,
    identity: &[u8],
    lamports: u64,
    stored_identity: &[u8],
) -> Account {
    Account {
        lamports,
        data: expected_advanced_data(nonce, scheme, identity, stored_identity),
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

/// Expected on-chain account data after a successful advance: the header
/// with `nonce = next_nonce` followed by the unchanged identity.
pub fn expected_advanced_data(
    next_nonce: [u8; 32],
    scheme: &Address,
    identity: &[u8],
    stored_identity: &[u8],
) -> Vec<u8> {
    [
        header(next_nonce, scheme, identity),
        stored_identity.to_vec(),
    ]
    .concat()
}

/// Drive the SPL mint-authority round-trip flow for any scheme.
///
/// `identity` is what the account was created with.
///
/// `sign_advance(nonce, pre, post)` returns the signed advance: its
/// `Verify`, then the `advance`. The helper builds the `passthrough` that
/// hands the mint authority over and passes it in `post`, so the closure
/// only signs.
pub fn run_round_trip_spl<F>(scheme: &Address, identity: &[u8], sign_advance: F)
where
    F: Fn(&[u8; 32], &[Instruction], &[Instruction]) -> Vec<Instruction>,
{
    let stored_identity = &stored(scheme, identity);
    let mut mollusk = mollusk();
    token::add_program(&mut mollusk);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;

    let (token_program, token_program_account) = keyed_account();
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(10_000_000_000, 0, &Address::default()),
    );

    let (vector, _) = find_vector_pda(scheme, identity);
    let vector_account = build_vector_account(
        NONCE,
        scheme,
        identity,
        mollusk
            .sysvars
            .rent
            .minimum_balance(account_len(stored_identity)),
        stored_identity,
    );

    let (mint, mint_account) = (
        Address::new_unique(),
        token::create_account_for_mint(Mint {
            mint_authority: COption::Some(vector),
            supply: 0,
            decimals: 6,
            is_initialized: true,
            freeze_authority: COption::None,
        }),
    );

    let (destination, destination_account) = (
        Address::new_unique(),
        token::create_account_for_token_account(TokenAccount {
            mint,
            owner: Address::new_unique(),
            amount: 0,
            delegate: COption::None,
            state: AccountState::Initialized,
            is_native: COption::None,
            delegated_amount: 0,
            close_authority: COption::None,
        }),
    );

    let pda_to_eoa_ix = set_authority(
        &token::ID,
        &mint,
        Some(&eoa),
        AuthorityType::MintTokens,
        &vector,
        &[],
    )
    .unwrap();
    let mint_to_ix = mint_to(&token::ID, &mint, &destination, &eoa, &[], 10_000).unwrap();
    let eoa_to_pda_ix = set_authority(
        &token::ID,
        &mint,
        Some(&vector),
        AuthorityType::MintTokens,
        &eoa,
        &[],
    )
    .unwrap();

    // The passthrough hands the mint authority over, signing as the account.
    // The transaction is `[verify, advance, passthrough, mint_to,
    // eoa_to_pda]`, and the advance's signature covers all of it but the
    // `Verify`.
    let passthrough_ix = create_passthrough_instruction(
        &[PassthroughSigner::vector(scheme, identity)],
        &[pda_to_eoa_ix],
    );
    let post_ixs = [
        passthrough_ix.clone(),
        mint_to_ix.clone(),
        eoa_to_pda_ix.clone(),
    ];
    let advance_ixs = sign_advance(&NONCE, &[], &post_ixs);

    let next_nonce = advance_message(
        &[(AdvanceSigner::new(scheme, identity), NONCE)],
        &[],
        &post_ixs,
        None,
        None,
    );

    let expected_vector_data =
        expected_advanced_data(next_nonce, scheme, identity, stored_identity);

    let accounts = [
        (vector, vector_account),
        (token_program, token_program_account),
        (mint, mint_account),
        (destination, destination_account),
        (eoa, eoa_account),
    ];

    let mut expected_mint_data = vec![0u8; Mint::LEN];
    Mint::pack(
        Mint {
            mint_authority: COption::Some(vector),
            supply: 10_000,
            decimals: 6,
            is_initialized: true,
            freeze_authority: COption::None,
        },
        &mut expected_mint_data,
    )
    .unwrap();

    let transaction: Vec<&Instruction> = advance_ixs
        .iter()
        .chain([&passthrough_ix, &mint_to_ix, &eoa_to_pda_ix])
        .collect();
    let result = process_transaction(
        &mollusk,
        &transaction,
        &accounts,
        &[
            Check::success(),
            Check::account(&vector).data(&expected_vector_data).build(),
            Check::account(&mint).data(&expected_mint_data).build(),
        ],
    );
    println!(
        "verifier {} spl-round-trip: {} CUs",
        scheme, result.compute_units_consumed
    );
}

/// Rent of a small account, for the tests that only need some.
pub const RENT: u64 = 1_500_000;

/// [`mollusk`] at `slot`.
pub fn at(slot: u64) -> Mollusk {
    let mut mollusk = mollusk();
    mollusk.warp_to_slot(slot);
    mollusk
}

/// `instructions` as the references [`process_transaction`] takes.
pub fn refs(instructions: &[Instruction]) -> Vec<&Instruction> {
    instructions.iter().collect()
}

/// The secp256k1 key of [`SECP256K1_PRIVKEY`].
pub fn signing_key() -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_bytes(&SECP256K1_PRIVKEY.into()).unwrap()
}
