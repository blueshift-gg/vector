//! ML-DSA-44 tests.
//!
//! The identity is the 64-byte hash of the 1,312-byte public key (`tr`).
//! The key itself is prepared once into a key account of the verifier, by
//! its `Prepare`, and every `Verify` reads it there.

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer};
use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{
        types::{TransactionProgramResult, TransactionResult},
        Check, ProgramResult,
    },
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_ml_dsa::ml_dsa_44::VerifyingKey;
use solana_program_error::ProgramError;
use vector_adapter::{
    create_initialize_mldsa44, create_prepare_mldsa44, mldsa44_identity, MLDSA44,
    MLDSA44_PREPARED_LEN, MLDSA44_PUBLIC_KEY_LEN, MLDSA44_VERIFIER,
};
use vector_core::{
    advance_vector_digest, create_multi_advance_instructions, create_passthrough_instruction,
    create_withdraw_subinstruction, find_vector_pda, verify_advance, AdvanceEntry, AdvanceSigner,
    SignerNonce, VectorAccount, VerifyError, NEVER_EXPIRES,
};

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mollusk, process_transaction,
    run_round_trip_spl, NONCE,
};

/// The per-transaction compute cap registration has to fit.
const TRANSACTION_CU_LIMIT: u64 = 1_400_000;

type PublicKey = [u8; MLDSA44_PUBLIC_KEY_LEN];
type Signature = [u8; ml_dsa_44::SIG_LEN];

fn keypair() -> (PublicKey, ml_dsa_44::PrivateKey) {
    let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
    (pk.into_bytes(), sk)
}

fn sign(digest: &[u8; 32], sk: &ml_dsa_44::PrivateKey) -> Signature {
    sk.try_sign(&vector_core::signed(digest), &[]).unwrap()
}

/// What `Prepare` writes for `public_key`.
fn prepared(public_key: &PublicKey) -> Vec<u8> {
    VerifyingKey::<false>::from_bytes(public_key)
        .prepare()
        .as_bytes()
        .to_vec()
}

/// A key account as `Prepare` leaves it for `public_key`.
fn key_account(mollusk: &Mollusk, public_key: &PublicKey) -> Account {
    Account {
        lamports: mollusk.sysvars.rent.minimum_balance(MLDSA44_PREPARED_LEN),
        data: prepared(public_key),
        owner: MLDSA44_VERIFIER,
        executable: false,
        rent_epoch: 0,
    }
}

/// `[verify, advance]` for the account of `identity`, whose `Verify` reads
/// `key_accounts`.
fn advance_ixs(
    identity: &[u8],
    key_accounts: &[Address],
    digest: &[u8; 32],
    signature: &[u8],
) -> [Instruction; 2] {
    let signer = AdvanceSigner {
        verify_accounts: key_accounts,
        ..AdvanceSigner::new(&MLDSA44, identity)
    };
    create_multi_advance_instructions(NEVER_EXPIRES, &[(signer, digest, signature)])
        .try_into()
        .unwrap()
}

/// The offline check: its key is the public key, as the account stores only
/// its hash.
fn verify_offline(
    public_key: &PublicKey,
    nonce: &[u8; 32],
    signature: &[u8],
) -> Result<[u8; 32], VerifyError> {
    let identity = mldsa44_identity(public_key);
    let entry = AdvanceEntry {
        current_key: Some(public_key),
        ..AdvanceEntry::new(
            AdvanceSigner::new(&MLDSA44, &identity),
            SignerNonce::Vector(*nonce),
            signature,
        )
    };
    verify_advance(NEVER_EXPIRES, &[entry], &[], &[], None, None).map(|digests| digests[0])
}

#[test]
fn register_in_one_transaction() {
    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;

    let (pk, sk) = keypair();
    let identity = mldsa44_identity(&pk);
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let (payer, payer_account) = (
        Address::new_unique(),
        Account::new(1_000_000_000, 0, &system_program),
    );
    let (vector, _) = find_vector_pda(&MLDSA44, &identity);
    let key = Address::new_unique();

    let initialize = create_initialize_mldsa44(&payer, &pk);
    let [create, prepare] = create_prepare_mldsa44(
        &payer,
        &key,
        mollusk.sysvars.rent.minimum_balance(MLDSA44_PREPARED_LEN),
        &pk,
    );

    let result = process_transaction(
        &mollusk,
        &[&initialize, &create, &prepare],
        &[
            (payer, payer_account),
            (vector, Account::default()),
            (key, Account::default()),
            (system_program, system_program_account),
        ],
        &[
            Check::success(),
            Check::account(&vector)
                .space(account_len(&identity))
                .build(),
            Check::account(&key)
                .owner(&MLDSA44_VERIFIER)
                .data(&prepared(&pk))
                .build(),
        ],
    );
    assert!(result.compute_units_consumed <= TRANSACTION_CU_LIMIT);
    println!(
        "mldsa44 registration: {} CUs",
        result.compute_units_consumed
    );

    // The vector account names the verifier and stores `tr`, which the
    // prepared key ends with: tr = SHAKE256(pk, 64 bytes).
    let registered = result.get_account(&vector).unwrap().clone();
    let prepared_key = result.get_account(&key).unwrap().clone();
    assert_eq!(&registered.data[64..96], MLDSA44_VERIFIER.as_ref());
    assert_eq!(registered.data[VectorAccount::HEADER_LEN..], identity);
    assert_eq!(prepared_key.data[MLDSA44_PREPARED_LEN - 64..], identity);

    // Registration is complete: an advance signed with the key verifies.
    let nonce: [u8; 32] = registered.data[..32].try_into().unwrap();
    let digest = advance_vector_digest(&MLDSA44, &nonce, &identity, &[], &[], None);
    let [verify, advance] = advance_ixs(&identity, &[key], &digest, &sign(&digest, &sk));
    let advanced = process_transaction(
        &mollusk,
        &[&verify, &advance],
        &[(vector, registered), (key, prepared_key)],
        &[Check::success()],
    );
    println!("mldsa44 advance: {} CUs", advanced.compute_units_consumed);
}

// What `Prepare` refuses.

/// A key account as System `CreateAccount` leaves it for `Prepare`.
fn unprepared() -> Account {
    Account::new(1_000_000_000, MLDSA44_PREPARED_LEN, &MLDSA44_VERIFIER)
}

fn prepare(key_account: Account, signs: bool) -> ProgramResult {
    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;
    let (pk, _) = keypair();
    let key = Address::new_unique();
    let [_, mut prepare] = create_prepare_mldsa44(&Address::new_unique(), &key, 0, &pk);
    prepare.accounts[0].is_signer = signs;
    let accounts = [(key, key_account)];
    let result = mollusk.process_instruction(&prepare, &accounts);
    if result.program_result.is_err() {
        assert_eq!(result.resulting_accounts, accounts);
    }
    result.program_result
}

#[test]
fn prepare_fills_a_new_key_account() {
    assert_eq!(prepare(unprepared(), true), ProgramResult::Success);
}

/// The key account signs its `CreateAccount` and its `Prepare`: without the
/// signature, anyone could write a key into an account someone else made.
#[test]
fn prepare_refuses_a_key_account_that_does_not_sign() {
    assert_eq!(
        prepare(unprepared(), false),
        ProgramResult::Failure(ProgramError::MissingRequiredSignature)
    );
}

#[test]
fn prepare_refuses_an_account_of_another_program() {
    let foreign = Account::new(1_000_000_000, MLDSA44_PREPARED_LEN, &Address::new_unique());
    assert_eq!(
        prepare(foreign, true),
        ProgramResult::Failure(ProgramError::InvalidAccountOwner)
    );
}

#[test]
fn prepare_refuses_an_account_of_another_length() {
    for len in [0, MLDSA44_PREPARED_LEN - 1, MLDSA44_PREPARED_LEN + 1] {
        let account = Account::new(1_000_000_000, len, &MLDSA44_VERIFIER);
        assert_eq!(
            prepare(account, true),
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
}

/// An account at `NONCE`, its key account, and the digest an empty advance
/// on it signs.
struct World {
    mollusk: Mollusk,
    pk: PublicKey,
    sk: ml_dsa_44::PrivateKey,
    identity: [u8; 64],
    vector: Address,
    account: Account,
    key: Address,
    key_account: Account,
    digest: [u8; 32],
}

impl World {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 400_000;
        let (pk, sk) = keypair();
        let identity = mldsa44_identity(&pk);
        let (vector, _) = find_vector_pda(&MLDSA44, &identity);
        let account = build_vector_account(
            NONCE,
            &MLDSA44,
            &identity,
            mollusk.sysvars.rent.minimum_balance(account_len(&identity)),
            &identity,
        );
        let key_account = key_account(&mollusk, &pk);
        let digest = advance_vector_digest(&MLDSA44, &NONCE, &identity, &[], &[], None);
        Self {
            mollusk,
            pk,
            sk,
            identity,
            vector,
            account,
            key: Address::new_unique(),
            key_account,
            digest,
        }
    }

    fn accounts(&self) -> [(Address, Account); 2] {
        [
            (self.vector, self.account.clone()),
            (self.key, self.key_account.clone()),
        ]
    }

    fn advance(&self, signature: &[u8]) -> TransactionResult {
        let [verify, advance] = advance_ixs(&self.identity, &[self.key], &self.digest, signature);
        process_transaction(&self.mollusk, &[&verify, &advance], &self.accounts(), &[])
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
            let signature = sign(&self.digest, &self.sk);
            if signature[HINT_COUNTS + 3] < 80 {
                return signature;
            }
        }
    }
}

#[test]
fn advance_empty() {
    let world = World::new();
    let signature = sign(&world.digest, &world.sk);
    assert_eq!(
        verify_offline(&world.pk, &NONCE, &signature),
        Ok(world.digest)
    );
    let [verify, advance] = advance_ixs(&world.identity, &[world.key], &world.digest, &signature);
    let expected = expected_advanced_data(world.digest, &MLDSA44, &world.identity, &world.identity);

    let result = process_transaction(
        &world.mollusk,
        &[&verify, &advance],
        &world.accounts(),
        &[
            Check::success(),
            Check::account(&world.vector).data(&expected).build(),
            Check::account(&world.key)
                .data(&world.key_account.data)
                .build(),
        ],
    );
    println!("mldsa44 advance: {} CUs", result.compute_units_consumed);

    // The same two again: the signature still verifies, over a digest the
    // account has moved past.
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
        assert_eq!(
            verify_offline(&world.pk, &NONCE, &invalid),
            Err(VerifyError::SignatureInvalid)
        );
        world.assert_rejected(&invalid);
    }
}

fn sk_sign_with_context(world: &World, context: &[u8]) -> Signature {
    world
        .sk
        .try_sign(&vector_core::signed(&world.digest), context)
        .unwrap()
}

#[test]
fn client_encoding_matches_typescript() {
    let pk = [0x44; MLDSA44_PUBLIC_KEY_LEN];
    let identity = mldsa44_identity(&pk);
    let receiver = Address::new_from_array([9; 32]);
    let (pda, bump) = find_vector_pda(&MLDSA44, &identity);
    assert_eq!(
        pda.to_string(),
        "J2XavezdxHuVH3XAvTcNbg3saPEHfrwZDpakfYBG5jUW"
    );
    assert_eq!(bump, 253);
    let post = create_passthrough_instruction(
        &MLDSA44,
        &identity,
        &[create_withdraw_subinstruction(
            &MLDSA44, &identity, &receiver, 1234,
        )],
    );
    let digest = advance_vector_digest(&MLDSA44, &NONCE, &identity, &[], &[post], None);
    assert_eq!(
        digest,
        [
            172, 96, 41, 12, 255, 58, 207, 114, 232, 97, 1, 15, 170, 62, 36, 221, 5, 114, 46, 212,
            73, 35, 147, 171, 158, 242, 28, 225, 235, 200, 181, 3
        ]
    );
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    let (pk, sk) = keypair();
    let identity = mldsa44_identity(&pk);
    let key = Address::new_unique();
    let key_account = key_account(&mollusk(), &pk);
    run_round_trip_spl(
        &MLDSA44,
        &identity,
        &[(key, key_account)],
        |nonce, pre, post| {
            let digest = advance_vector_digest(&MLDSA44, nonce, &identity, pre, post, None);
            advance_ixs(&identity, &[key], &digest, &sign(&digest, &sk)).to_vec()
        },
    );
}

// What `Verify` refuses about the key account.

#[test]
fn verify_refuses_to_go_without_a_key_account() {
    let world = World::new();
    let [verify, advance] = advance_ixs(
        &world.identity,
        &[],
        &world.digest,
        &sign(&world.digest, &world.sk),
    );
    let result = process_transaction(&world.mollusk, &[&verify, &advance], &world.accounts(), &[]);
    world.assert_verify_fails(result, ProgramError::NotEnoughAccountKeys);
}

/// Only `Prepare` writes an account of the verifier. Anyone can write the
/// same bytes, or a key of their own making, into an account of theirs.
#[test]
fn verify_refuses_a_key_account_of_another_program() {
    let mut world = World::new();
    world.key_account.owner = Address::new_unique();
    world.assert_verify_fails(
        world.advance(&sign(&world.digest, &world.sk)),
        ProgramError::InvalidAccountOwner,
    );
}

/// A prepared key that is not the one the account names, with a signature
/// its own key made.
#[test]
fn verify_refuses_the_prepared_key_of_another_key() {
    let mut world = World::new();
    let (other_pk, other_sk) = keypair();
    world.key_account = key_account(&world.mollusk, &other_pk);
    world.assert_verify_fails(
        world.advance(&sign(&world.digest, &other_sk)),
        ProgramError::InvalidAccountData,
    );
}

/// A key account created and not yet prepared holds no key.
#[test]
fn verify_refuses_a_key_account_not_yet_prepared() {
    let mut world = World::new();
    world.key_account = unprepared();
    world.assert_verify_fails(
        world.advance(&sign(&world.digest, &world.sk)),
        ProgramError::InvalidAccountData,
    );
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
    let signature = sign(&world.digest, &world.sk);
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
            let mut signature = sign(&world.digest, &world.sk);
            signature[at] ^= 1 << bit;
            world.assert_rejected(&signature);
        }
    }
}

#[test]
fn advance_signature_over_another_digest_fails() {
    let world = World::new();
    world.assert_rejected(&sign(&[7; 32], &world.sk));
}

#[test]
fn advance_signature_of_another_key_fails() {
    let world = World::new();
    let (_, other) = keypair();
    world.assert_rejected(&sign(&world.digest, &other));
}

/// Nobody signs what a `Verify` holds, so anyone can change it: a byte
/// more or less is no longer a signature.
#[test]
fn advance_signature_of_another_length_fails() {
    let world = World::new();
    let signature = sign(&world.digest, &world.sk);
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
        let mut signature = sign(&world.digest, &world.sk);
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
