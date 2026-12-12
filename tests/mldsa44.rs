//! ML-DSA-44 tests.
//!
//! The account of a key is created with the 1,312-byte public key, and its
//! verifier adds the key prepared, 20,544 bytes, a polynomial at a time as
//! `Initialize` asks for them: three `Initialize` in all. Every `Verify`
//! reads the prepared key in the account.

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer};
use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program},
    result::{
        types::{TransactionProgramResult, TransactionResult},
        Check, ProgramResult,
    },
    Mollusk,
};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_ml_dsa::ml_dsa_44::VerifyingKey;
use solana_program_error::ProgramError;
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_initialize_instructions,
    create_initialize_nonce_instruction, create_passthrough_instruction,
    create_withdraw_subinstruction, find_vector_pda, AdvanceSigner, PassthroughSigner,
    VectorAccount,
};

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mldsa44_stored, mollusk,
    process_transaction, Key, NONCE,
};
use crate::keys::{
    ed25519_pubkey, ED25519, FALCON512, MLDSA44, MLDSA44_IDENTITY_LEN, MLDSA44_PUBLIC_KEY_LEN,
};

type PublicKey = [u8; MLDSA44_PUBLIC_KEY_LEN];
type Signature = [u8; ml_dsa_44::SIG_LEN];
type Accounts = Vec<(Address, Account)>;

fn keypair() -> (PublicKey, ml_dsa_44::PrivateKey) {
    let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
    (pk.into_bytes(), sk)
}

fn sign(message: &[u8; 32], sk: &ml_dsa_44::PrivateKey) -> Signature {
    sk.try_sign(&solana_vector_sdk::signed(message), &[])
        .unwrap()
}

/// What registration has to fit: the most compute one transaction gets.
const TRANSACTION_CU_LIMIT: u64 = 1_400_000;

/// What each payer of a registration starts with.
const FUNDS: u64 = 10_000_000_000;

/// How long the account is after each `Initialize`: the header and the
/// public key with 8 polynomials, 10 more, then the last 2 and the hash.
const LENGTHS: [usize; 3] = [
    1_424 + 8 * 1_024,
    1_424 + 18 * 1_024,
    112 + MLDSA44_IDENTITY_LEN,
];

/// Where the accounts of a [`Registration`] are.
const PAYER: usize = 0;
const OTHER_PAYER: usize = 1;
const VECTOR: usize = 2;

/// The registration of a new key, not yet sent: its `Initialize` calls,
/// and the accounts as they are before them.
struct Registration {
    mollusk: Mollusk,
    pk: PublicKey,
    sk: ml_dsa_44::PrivateKey,
    instructions: Vec<Instruction>,
    accounts: Vec<(Address, Account)>,
}

impl Registration {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;
        let (pk, sk) = keypair();
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let payer = Address::new_unique();
        let (vector, _) = find_vector_pda(&MLDSA44, &pk);
        Self {
            instructions: create_initialize_instructions(
                &payer,
                &MLDSA44,
                &pk,
                MLDSA44_IDENTITY_LEN,
            ),
            accounts: vec![
                (payer, Account::new(FUNDS, 0, &system_program)),
                (
                    Address::new_unique(),
                    Account::new(FUNDS, 0, &system_program),
                ),
                (vector, Account::default()),
                (system_program, system_program_account),
                (MLDSA44, create_program_account_loader_v3(&MLDSA44)),
                (FALCON512, create_program_account_loader_v3(&FALCON512)),
            ],
            mollusk,
            pk,
            sk,
        }
    }

    fn rent(&self, len: usize) -> u64 {
        self.mollusk.sysvars.rent.minimum_balance(len)
    }

    fn vector(&self) -> &Account {
        &self.accounts[VECTOR].1
    }

    /// Run one instruction. One that fails changes nothing.
    fn send(&mut self, instruction: &Instruction) -> ProgramResult {
        let result = self
            .mollusk
            .process_instruction(instruction, &self.accounts);
        if result.program_result.is_err() {
            assert_eq!(result.resulting_accounts, self.accounts);
        }
        println!("mldsa44 initialize: {} CUs", result.compute_units_consumed);
        self.accounts = result.resulting_accounts;
        result.program_result
    }

    /// An advance of the account as it is, signed by its key.
    fn advance(&self) -> TransactionResult {
        let (vector, account) = self.accounts[VECTOR].clone();
        let nonce: [u8; 32] = account.data[..32].try_into().unwrap();
        let signer = AdvanceSigner::new(&MLDSA44, &self.pk);
        let message = advance_message(&[(signer, nonce)], &[], &[], None, None);
        let signature = sign(&message, &self.sk);
        let advance = create_advance_instructions(&message, &[(signer, &signature)], None);
        process_transaction(
            &self.mollusk,
            &advance.iter().collect::<Vec<_>>(),
            &[(vector, account)],
            &[],
        )
    }
}

/// One transaction registers a key, in three `Initialize`. The account then
/// holds the public key and the key prepared, as `solana-ml-dsa` prepares
/// it off chain; the payer is out its rent; and an advance the key signed
/// verifies.
#[test]
fn register_in_one_transaction_then_advance() {
    let mut registration = Registration::new();
    assert_eq!(registration.instructions.len(), 3);

    let result = registration
        .mollusk
        .process_and_validate_transaction_instructions(
            &registration.instructions,
            &registration.accounts,
            &[Check::success()],
            None,
        );
    assert!(result.compute_units_consumed < TRANSACTION_CU_LIMIT);
    println!(
        "mldsa44 initialize: {} CUs in one transaction",
        result.compute_units_consumed
    );
    registration.accounts = result.resulting_accounts;

    let registered = registration.vector();
    let rent = registration.rent(registered.data.len());
    assert_eq!(registered.owner, solana_vector_sdk::ID);
    assert_eq!(registered.lamports, rent);
    assert_eq!(registered.data[64..96], *MLDSA44.as_ref());
    let prepared = VerifyingKey::<false>::from_bytes(&registration.pk).prepare();
    assert_eq!(
        registered.data[VectorAccount::HEADER_LEN..],
        [&registration.pk[..], prepared.as_bytes()].concat()
    );
    assert_eq!(registration.accounts[PAYER].1.lamports, FUNDS - rent);

    let advanced = registration.advance();
    assert_eq!(advanced.program_result, TransactionProgramResult::Success);
    println!("mldsa44 advance: {} CUs", advanced.compute_units_consumed);
}

/// The same three one by one, as three transactions would land them, the
/// later two another payer's. The account grows by whole polynomials and
/// holds the rent of its length after each, paid by that call's payer. It
/// has no nonce, and nothing acts for it, until the third. The account is
/// the one a single transaction makes. Calls after it change nothing.
#[test]
fn an_account_is_unfinished_until_the_last_initialize() {
    let mut registration = Registration::new();
    let (vector, other_payer) = (
        registration.accounts[VECTOR].0,
        registration.accounts[OTHER_PAYER].0,
    );
    let mut calls = registration.instructions.clone();
    for call in &mut calls[1..] {
        call.accounts[0] = AccountMeta::new(other_payer, true);
    }

    let mut paid = [0, 0];
    for (landed, call) in calls.iter().enumerate() {
        assert_eq!(registration.send(call), ProgramResult::Success);
        let account = registration.vector().clone();
        assert_eq!(account.data.len(), LENGTHS[landed]);
        assert_eq!(account.lamports, registration.rent(LENGTHS[landed]));
        assert_eq!(account.data[64..96], *MLDSA44.as_ref());
        paid[landed.min(1)] = account.lamports - paid[0];
        assert_eq!(registration.accounts[PAYER].1.lamports, FUNDS - paid[0]);
        assert_eq!(
            registration.accounts[OTHER_PAYER].1.lamports,
            FUNDS - paid[1]
        );
        if landed == 2 {
            break;
        }
        assert_eq!(account.data[..32], [0; 32]);

        // No advance: its key signs, and there is no whole key to check.
        let advanced = registration.advance();
        assert!(matches!(
            advanced.program_result,
            TransactionProgramResult::Failure(0, _)
        ));
        assert_eq!(advanced.resulting_accounts, [(vector, account.clone())]);
        // No nonce account.
        let nonce = Address::new_unique();
        let accounts = [
            (vector, account),
            (
                nonce,
                Account::new(1_000_000_000, 72, &solana_vector_sdk::ID),
            ),
        ];
        let result = registration.mollusk.process_instruction(
            &create_initialize_nonce_instruction(&nonce, &vector),
            &accounts,
        );
        assert_eq!(
            result.program_result,
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
    assert_eq!(
        registration.vector().data[VectorAccount::HEADER_LEN..],
        mldsa44_stored(&registration.pk)
    );

    let complete = registration.accounts.clone();
    for call in [&calls[0], &calls[2]] {
        assert_eq!(registration.send(call), ProgramResult::Success);
    }
    assert_eq!(registration.accounts, complete);
    assert_eq!(
        registration.advance().program_result,
        TransactionProgramResult::Success
    );
}

/// The verifier is the one the account was created with, on every call:
/// the address commits to it, and it alone says what the identity is. A
/// later call that names another program is refused, whoever sends it. So
/// is one that brings another key; one that brings the same key goes on.
#[test]
fn a_later_initialize_refuses_another_verifier_and_another_key() {
    for landed in [1, 2] {
        let mut registration = Registration::new();
        let calls = registration.instructions.clone();
        for call in &calls[..landed] {
            assert_eq!(registration.send(call), ProgramResult::Success);
        }

        for attacker in [FALCON512, registration.accounts[OTHER_PAYER].0] {
            let mut other_verifier = calls[landed].clone();
            other_verifier.accounts[3].pubkey = attacker;
            assert_eq!(
                registration.send(&other_verifier),
                ProgramResult::Failure(ProgramError::IncorrectProgramId)
            );
        }
        let (other, _) = keypair();
        for key in [&other[..], &[7; 32]] {
            let mut with_key = calls[landed].clone();
            with_key.data.extend_from_slice(key);
            assert_eq!(
                registration.send(&with_key),
                ProgramResult::Failure(ProgramError::InvalidInstructionData)
            );
        }
        let mut same_key = calls[landed].clone();
        same_key.data.extend_from_slice(&registration.pk);
        assert_eq!(registration.send(&same_key), ProgramResult::Success);

        // It still takes the rest.
        for call in &calls[landed..] {
            assert_eq!(registration.send(call), ProgramResult::Success);
        }
        assert_eq!(
            registration.advance().program_result,
            TransactionProgramResult::Success
        );
    }
}

/// An account is created only with a whole public key: the verifier is
/// asked what follows it, and can say nothing of anything else.
#[test]
fn initialize_refuses_a_key_of_another_length() {
    for len in [0, 32, MLDSA44_PUBLIC_KEY_LEN - 1] {
        let mut registration = Registration::new();
        let key = &registration.pk[..len];
        let mut initialize = registration.instructions[0].clone();
        initialize.data.truncate(1 + len);
        initialize.accounts[1].pubkey = find_vector_pda(&MLDSA44, key).0;
        registration.accounts[VECTOR].0 = initialize.accounts[1].pubkey;
        assert_eq!(
            registration.send(&initialize),
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
}

/// Anything but a whole prepared key after the public key verifies nothing.
#[test]
fn verify_refuses_an_identity_of_another_length() {
    let mut world = World::new();
    for len in [world.stored.len() - 4, world.stored.len() + 4] {
        world
            .account
            .data
            .resize(VectorAccount::HEADER_LEN + len, 0);
        world.assert_verify_fails(
            world.advance(&sign(&world.message, &world.sk)),
            ProgramError::InvalidAccountData,
        );
    }
}

/// The identity of one key, with a signature another key made.
#[test]
fn verify_refuses_the_account_of_another_key() {
    let mut world = World::new();
    let (other_pk, other_sk) = keypair();
    let stored = mldsa44_stored(&other_pk);
    world.account.data[VectorAccount::HEADER_LEN..].copy_from_slice(&stored);
    // The account's own key no longer signs for it; the stored one does,
    // which is why only the address says whose account it is.
    world.assert_rejected(&sign(&world.message, &world.sk));
    assert_eq!(
        world
            .advance(&sign(&world.message, &other_sk))
            .program_result,
        TransactionProgramResult::Success
    );
}

/// An account at `NONCE`, and the message of an empty advance on it.
struct World {
    mollusk: Mollusk,
    sk: ml_dsa_44::PrivateKey,
    /// The public key: what the address commits to.
    identity: Vec<u8>,
    /// What the account holds after its header.
    stored: Vec<u8>,
    vector: Address,
    account: Account,
    message: [u8; 32],
}

impl World {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 400_000;
        let (pk, sk) = keypair();
        let (identity, stored) = (pk.to_vec(), mldsa44_stored(&pk));
        let (vector, _) = find_vector_pda(&MLDSA44, &identity);
        let account = build_vector_account(
            NONCE,
            &MLDSA44,
            &identity,
            mollusk.sysvars.rent.minimum_balance(account_len(&stored)),
            &stored,
        );
        let message = advance_message(
            &[(AdvanceSigner::new(&MLDSA44, &identity), NONCE)],
            &[],
            &[],
            None,
            None,
        );
        Self {
            mollusk,
            sk,
            identity,
            stored,
            vector,
            account,
            message,
        }
    }

    fn accounts(&self) -> [(Address, Account); 1] {
        [(self.vector, self.account.clone())]
    }

    fn advance(&self, signature: &[u8]) -> TransactionResult {
        let advance = create_advance_instructions(
            &self.message,
            &[(AdvanceSigner::new(&MLDSA44, &self.identity), signature)],
            None,
        );
        process_transaction(
            &self.mollusk,
            &advance.iter().collect::<Vec<_>>(),
            &self.accounts(),
            &[],
        )
    }

    /// The `Verify` fails with `error`, and leaves the accounts as they were.
    fn assert_verify_fails(&self, result: TransactionResult, error: ProgramError) {
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(0, error)
        );
        assert_eq!(result.resulting_accounts, self.accounts());
    }

    /// The verifier refuses the signature.
    fn assert_rejected(&self, signature: &[u8]) {
        self.assert_verify_fails(
            self.advance(signature),
            ProgramError::MissingRequiredSignature,
        );
    }

    /// A signature whose hint block has at least one free index slot.
    fn sign_with_room(&self) -> Signature {
        loop {
            let signature = sign(&self.message, &self.sk);
            if signature[HINT_COUNTS + 3] < 80 {
                return signature;
            }
        }
    }
}

#[test]
fn advance_empty() {
    let world = World::new();
    let signature = sign(&world.message, &world.sk);
    let [verify, advance]: [_; 2] = create_advance_instructions(
        &world.message,
        &[(AdvanceSigner::new(&MLDSA44, &world.identity), &signature)],
        None,
    )
    .try_into()
    .unwrap();
    let expected = expected_advanced_data(world.message, &MLDSA44, &world.identity, &world.stored);

    let result = process_transaction(
        &world.mollusk,
        &[&verify, &advance],
        &world.accounts(),
        &[
            Check::success(),
            Check::account(&world.vector).data(&expected).build(),
        ],
    );
    println!("mldsa44 advance: {} CUs", result.compute_units_consumed);

    // The same two again: the signature still verifies, over a message of
    // the nonce the account has moved past, which is not this
    // transaction's any more.
    let replay = process_transaction(
        &world.mollusk,
        &[&verify, &advance],
        &result.resulting_accounts,
        &[],
    );
    assert_eq!(
        replay.program_result,
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(replay.resulting_accounts, result.resulting_accounts);

    // The external signer must use the program's empty FIPS 204 context.
    let wrong_context = sk_sign_with_context(&world, b"another protocol");
    let mut tampered = signature;
    tampered[100] ^= 1;
    for invalid in [tampered, wrong_context] {
        world.assert_rejected(&invalid);
    }
}

fn sk_sign_with_context(world: &World, context: &[u8]) -> Signature {
    world
        .sk
        .try_sign(&solana_vector_sdk::signed(&world.message), context)
        .unwrap()
}

#[test]
fn client_encoding_matches_typescript() {
    let identity = [0x44; MLDSA44_PUBLIC_KEY_LEN];
    let receiver = Address::new_from_array([9; 32]);
    let (pda, bump) = find_vector_pda(&MLDSA44, &identity);
    // The address is that of the verifier and the public key.
    let seed = Sha256::digest([MLDSA44.as_ref(), &identity].concat());
    assert_eq!(
        (pda, bump),
        Address::find_program_address(&[b"vector", &seed], &solana_vector_sdk::ID)
    );
    assert_eq!(
        pda.to_string(),
        "9NAu4LD3CiDk3Y9hNZWL2qXNFiudEhqgCe8NhhcxxoFT"
    );
    assert_eq!(bump, 255);
    let post = create_passthrough_instruction(
        &[PassthroughSigner::vector(&MLDSA44, &identity)],
        &[create_withdraw_subinstruction(
            &MLDSA44, &identity, &receiver, 1234,
        )],
    );
    let message = advance_message(
        &[(AdvanceSigner::new(&MLDSA44, &identity), NONCE)],
        &[],
        &[post],
        None,
        None,
    );
    assert_eq!(
        message,
        [
            102, 119, 164, 86, 236, 218, 233, 183, 227, 111, 224, 67, 166, 245, 243, 129, 186, 235,
            238, 18, 37, 95, 181, 15, 179, 229, 54, 226, 249, 170, 218, 107
        ]
    );
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    let (pk, sk) = keypair();
    let identity = pk;
    Key {
        name: "mldsa44",
        verifier: &MLDSA44,
        identity: &identity,
        sign: &|message| sign(message, &sk).to_vec(),
    }
    .round_trip_spl();
}

// What `Verify` refuses about the signature.

/// Signature regions: `c_tilde`, `z`, and the hint block (80 indices, then
/// one cumulative count per polynomial).
const Z_START: usize = 32;
const HINT_START: usize = 2336;
const HINT_COUNTS: usize = 2416;

#[test]
fn advance_untouched_signature_succeeds() {
    let world = World::new();
    let signature = sign(&world.message, &world.sk);
    assert_eq!(
        world.advance(&signature).program_result,
        TransactionProgramResult::Success
    );
}

#[test]
fn advance_flipped_bit_in_each_region_fails() {
    let world = World::new();
    // c_tilde, the start and end of z, and the hint indices and counts.
    for at in [
        0,
        31,
        Z_START,
        1000,
        HINT_START - 1,
        HINT_START,
        HINT_COUNTS,
        2419,
    ] {
        for bit in [0, 7] {
            let mut signature = sign(&world.message, &world.sk);
            signature[at] ^= 1 << bit;
            world.assert_rejected(&signature);
        }
    }
}

#[test]
fn advance_signature_over_another_message_fails() {
    let world = World::new();
    world.assert_rejected(&sign(&[7; 32], &world.sk));
}

#[test]
fn advance_signature_of_another_key_fails() {
    let world = World::new();
    let (_, other) = keypair();
    world.assert_rejected(&sign(&world.message, &other));
}

/// Nobody signs what a `Verify` holds, so anyone can change it: a byte
/// more or less is no longer a signature.
#[test]
fn advance_signature_of_another_length_fails() {
    let world = World::new();
    let signature = sign(&world.message, &world.sk);
    for signature in [
        &signature[..signature.len() - 1],
        &[&signature[..], &[0]].concat(),
    ] {
        world.assert_verify_fails(
            world.advance(signature),
            ProgramError::InvalidInstructionData,
        );
    }
}

#[test]
fn advance_hint_count_above_omega_fails() {
    let world = World::new();
    for count in [81, 255] {
        let mut signature = sign(&world.message, &world.sk);
        signature[HINT_COUNTS + 3] = count;
        world.assert_rejected(&signature);
    }
}

#[test]
fn advance_decreasing_hint_counts_fail() {
    let world = World::new();
    // The cumulative count drops from the third polynomial to the last.
    let mut signature = world.sign_with_room();
    signature[HINT_COUNTS + 2] = signature[HINT_COUNTS + 3] + 1;
    world.assert_rejected(&signature);
}

#[test]
fn advance_nonzero_hint_padding_fails() {
    let world = World::new();
    // An index slot after the last counted hint must be zero.
    let mut signature = world.sign_with_room();
    let free = HINT_START + signature[HINT_COUNTS + 3] as usize;
    signature[free] = 1;
    world.assert_rejected(&signature);
    signature[free] = 0;
    signature[HINT_COUNTS - 1] = 1;
    world.assert_rejected(&signature);
}

// With an Ed25519 signer: two verifier programs, one message.

/// The account and an Ed25519 account sign one `Advance`, and one
/// `Passthrough` withdraws from both. Returns the accounts, the transaction
/// `[ML-DSA-44 Verify, Ed25519 Verify, Advance, Passthrough]`, and its
/// message.
fn with_ed25519(world: &World) -> (Accounts, Vec<Instruction>, [u8; 32]) {
    use ed25519_dalek::Signer as _;

    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let ed25519 = ed25519_pubkey(&key);
    let (ed25519_vector, _) = find_vector_pda(&ED25519, &ed25519);
    let receiver = Address::new_unique();
    let mut mldsa44 = world.account.clone();
    mldsa44.lamports += FUNDS;
    let accounts = vec![
        (world.vector, mldsa44),
        (
            ed25519_vector,
            build_vector_account(NONCE, &ED25519, &ed25519, FUNDS, &ed25519),
        ),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];

    let signers = [
        AdvanceSigner::new(&MLDSA44, &world.identity),
        AdvanceSigner::new(&ED25519, &ed25519),
    ];
    let passthrough = create_passthrough_instruction(
        &[
            PassthroughSigner::vector(&MLDSA44, &world.identity),
            PassthroughSigner::vector(&ED25519, &ed25519),
        ],
        &[
            create_withdraw_subinstruction(&MLDSA44, &world.identity, &receiver, 1_000_000_000),
            create_withdraw_subinstruction(&ED25519, &ed25519, &receiver, 2_000_000_000),
        ],
    );
    let message = advance_message(
        &signers.map(|signer| (signer, NONCE)),
        &[],
        core::slice::from_ref(&passthrough),
        None,
        None,
    );
    let mldsa44_signature = sign(&message, &world.sk);
    let ed25519_signature = key.sign(&solana_vector_sdk::signed(&message)).to_bytes();
    let mut transaction = create_advance_instructions(
        &message,
        &[
            (signers[0], &mldsa44_signature),
            (signers[1], &ed25519_signature),
        ],
        None,
    );
    transaction.push(passthrough);
    (accounts, transaction, message)
}

/// Two schemes, two verifier programs, one `Advance`: each `Verify` names
/// the same message, each key signed it, and each account moves to it.
#[test]
fn mldsa44_and_ed25519_sign_one_advance() {
    let world = World::new();
    let (accounts, transaction, message) = with_ed25519(&world);
    assert_eq!(transaction[0].accounts[1], transaction[1].accounts[1]);

    let transaction: Vec<_> = transaction.iter().collect();
    let landed = process_transaction(&world.mollusk, &transaction, &accounts, &[]);
    assert_eq!(landed.program_result, TransactionProgramResult::Success);
    println!(
        "mldsa44 and ed25519 advance, two withdraws: {} CUs",
        landed.compute_units_consumed
    );
    for (before, after) in accounts.iter().zip(&landed.resulting_accounts) {
        assert_eq!(before.0, after.0);
    }
    let [mldsa44, ed25519, receiver] = &landed.resulting_accounts[..] else {
        panic!("three accounts");
    };
    assert_eq!(transaction[0].accounts[1].pubkey.to_bytes(), message);
    assert_eq!(mldsa44.1.data[..32], message);
    assert_eq!(ed25519.1.data[..32], message);
    assert_eq!(mldsa44.1.lamports, accounts[0].1.lamports - 1_000_000_000);
    assert_eq!(ed25519.1.lamports, FUNDS - 2_000_000_000);
    assert_eq!(receiver.1.lamports, 1_000_000 + 3_000_000_000);

    // Both nonces moved: both signatures still verify, over a message of
    // the old ones, and the `Advance` refuses it.
    let replayed = process_transaction(
        &world.mollusk,
        &transaction,
        &landed.resulting_accounts,
        &[],
    );
    assert_eq!(
        replayed.program_result,
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(replayed.resulting_accounts, landed.resulting_accounts);
}

/// One signature does not stand in for the other: with either one wrong,
/// the two `Verify`s in the other order, or one missing, nothing moves.
#[test]
fn advance_with_mldsa44_and_ed25519_needs_both_signatures() {
    let world = World::new();
    let (accounts, transaction, _) = with_ed25519(&world);
    let refused = |transaction: &[Instruction], at: usize| {
        let transaction: Vec<_> = transaction.iter().collect();
        let result = process_transaction(&world.mollusk, &transaction, &accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(at, ProgramError::MissingRequiredSignature)
        );
        assert_eq!(result.resulting_accounts, accounts);
    };

    // Each verifier refuses a signature that is not its key's.
    let mut wrong_mldsa44 = transaction.clone();
    wrong_mldsa44[0].data[1 + Z_START] ^= 1;
    refused(&wrong_mldsa44, 0);
    let mut wrong_ed25519 = transaction.clone();
    *wrong_ed25519[1].data.last_mut().unwrap() ^= 1;
    refused(&wrong_ed25519, 1);

    // Both `Verify`s pass: the `Advance` takes each in its signer's place.
    let mut swapped = transaction.clone();
    swapped.swap(0, 1);
    refused(&swapped, 2);

    // The `Advance`, now the second instruction, lists two signers.
    let mut without_ed25519 = transaction.clone();
    without_ed25519.remove(1);
    refused(&without_ed25519, 1);
}

/// A first `Initialize` stores whatever key it carries. One carrying the
/// public key and then polynomials of the caller's choosing would read as a
/// prepared key already under way, and the rest would be appended to it: an
/// account showing this public key with a prepared key that is not its own.
/// The verifier refuses to expand an account not created with exactly the
/// public key, so such an account never gets a nonce. The most a first call
/// can carry is 8 polynomials: an account grows by 10 KiB at most in one
/// instruction.
#[test]
fn an_account_created_with_more_than_the_public_key_never_completes() {
    for polynomials in [1, 8] {
        let mut registration = Registration::new();
        let mut key = registration.pk.to_vec();
        key.resize(key.len() + polynomials * 1024, 0);
        let (vector, _) = find_vector_pda(&MLDSA44, &key);
        registration.accounts[VECTOR].0 = vector;
        let mut first = registration.instructions[0].clone();
        let mut next = registration.instructions[1].clone();
        first.accounts[1].pubkey = vector;
        next.accounts[1].pubkey = vector;
        first.data = [&first.data[..1], &key].concat();

        // With one, the first call's own `Expand` refuses. With eight, there
        // is no room for one, so the account is created; every later call
        // refuses.
        if polynomials == 1 {
            assert_eq!(
                registration.send(&first),
                ProgramResult::Failure(ProgramError::InvalidAccountData)
            );
            continue;
        }
        assert_eq!(registration.send(&first), ProgramResult::Success);
        assert_eq!(
            registration.send(&next),
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
        assert_eq!(registration.vector().data[..32], [0; 32]);
    }
}

/// Anyone can open the account for a known public key: `Initialize` needs
/// no signature. Whoever sends which calls, the account ends with the key
/// prepared as its owner would have, and only the owner's key advances it.
/// The owner's own registration still lands, unchanged: its calls go on
/// from where the stranger stopped, and those after the end change nothing.
#[test]
fn an_account_opened_by_someone_else_holds_its_owners_key() {
    for calls in [1, 2, 3] {
        let mut registration = Registration::new();
        let stranger = registration.accounts[OTHER_PAYER].0;
        for call in &registration.instructions.clone()[..calls] {
            let mut call = call.clone();
            call.accounts[0] = AccountMeta::new(stranger, true);
            assert_eq!(registration.send(&call), ProgramResult::Success);
        }

        // Another key is no continuation of this account.
        let (other, _) = keypair();
        let mut foreign = registration.instructions[0].clone();
        foreign.data = [&foreign.data[..1], &other[..]].concat();
        if calls < 3 {
            assert_eq!(
                registration.send(&foreign),
                ProgramResult::Failure(ProgramError::InvalidInstructionData)
            );
        }

        let owners = registration.mollusk.process_transaction_instructions(
            &registration.instructions,
            &registration.accounts,
            None,
        );
        assert_eq!(owners.program_result, TransactionProgramResult::Success);
        registration.accounts = owners.resulting_accounts;

        let prepared = VerifyingKey::<false>::from_bytes(&registration.pk).prepare();
        assert_eq!(
            registration.vector().data[VectorAccount::HEADER_LEN..],
            [&registration.pk[..], prepared.as_bytes()].concat()
        );
        assert_eq!(
            registration.advance().program_result,
            TransactionProgramResult::Success
        );
    }
}
