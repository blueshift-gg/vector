//! MAYO-2 tests.
//!
//! The identity is the 2,928-byte compact public key. The account stores it
//! and the key's 119,712-byte prepared form, which the program expands as
//! twelve `initialize` calls grow the account, across several transactions.

use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check, ProgramResult},
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_mayo2::{Mayo2PreparedPubkey, Mayo2Pubkey};
use solana_program_error::ProgramError;
use vector_core::{
    advance_vector_digest, create_advance_instruction, create_initialize_mayo2,
    create_passthrough_instruction, create_withdraw_subinstruction, find_system_pda,
    find_vector_pda, resume_initialize_mayo2, verify_advance_signature, AdvanceSigner, VerifyError,
    MAYO2, MAYO2_INITIALIZE_PER_TRANSACTION,
};

use crate::common::{
    build_vector_account, expected_advanced_data, mollusk, process_transaction, run_round_trip_spl,
    NONCE,
};

/// The per-transaction compute cap registration has to fit.
const TRANSACTION_CU_LIMIT: u64 = 1_400_000;

/// Offset of the prepared key in what the account stores: after the compact
/// key and 4 bytes that align it.
const PREPARED: usize = MAYO2.identity_len + 4;

fn keypair(seed: u8) -> (mayo2::SecretKey, [u8; MAYO2.identity_len]) {
    let (sk, pk) = mayo2::keypair_from_seed(&[seed; mayo2::SECRET_KEY_BYTES]);
    (sk, *pk.as_bytes())
}

/// Sign `"vector:" || digest`, with randomness fixed by `seed` so failures
/// reproduce.
fn sign(digest: &[u8; 32], sk: &mayo2::SecretKey) -> [u8; MAYO2.signature_len] {
    let signature = mayo2::sign_with_randomness(sk, &vector_core::signed(digest), &[0x5a; 24]);
    *signature.as_bytes()
}

fn random_key(seed: u8) -> [u8; MAYO2.identity_len] {
    // Every byte string is a compact key; vary it so keys differ.
    let mut key = [0; MAYO2.identity_len];
    let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ seed as u64;
    for byte in &mut key {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *byte = x as u8;
    }
    key
}

/// What the account stores after its header for `public_key`.
pub fn stored_identity(public_key: &[u8; MAYO2.identity_len]) -> Vec<u8> {
    let prepared = Mayo2PreparedPubkey::new_boxed(Mayo2Pubkey::from_ref(public_key));
    [&public_key[..], &[0; 4], prepared.as_bytes()].concat()
}

#[test]
fn register_across_transactions() {
    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;

    let pk = random_key(1);
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let (payer, payer_account) = (
        Address::new_unique(),
        Account::new(10_000_000_000, 0, &system_program),
    );
    let (vector, bump) = find_vector_pda(&MAYO2, &pk);
    assert_eq!(MAYO2.account_len, 122_720);

    let transactions = create_initialize_mayo2(&payer, &pk);
    assert_eq!(transactions.iter().map(Vec::len).sum::<usize>(), 12);
    let mut accounts = vec![
        (payer, payer_account),
        (vector, Account::default()),
        (system_program, system_program_account),
    ];
    for (i, transaction) in transactions.iter().enumerate() {
        assert!(transaction.len() <= MAYO2_INITIALIZE_PER_TRANSACTION);
        let result = process_transaction(
            &mollusk,
            &transaction.iter().collect::<Vec<_>>(),
            &accounts,
            &[],
        );
        assert_eq!(result.program_result, TransactionProgramResult::Success);
        println!(
            "mayo2 registration transaction {i}: {} instructions, {} CUs",
            transaction.len(),
            result.compute_units_consumed
        );
        accounts = result.resulting_accounts;
    }

    let data = &accounts.iter().find(|(k, _)| *k == vector).unwrap().1.data;
    let (_, system_bump) = find_system_pda(&vector);
    assert_eq!(data.len(), MAYO2.account_len);
    assert_eq!(data[72..76], [MAYO2.id, bump, system_bump, 0]);
    assert_eq!(&data[76..], &stored_identity(&pk)[..]);
    assert_eq!(76 + PREPARED, 3008);

    // One more call is refused.
    let grow = &transactions[0][1];
    let full = mollusk.process_instruction(grow, &accounts);
    assert_eq!(
        full.program_result,
        ProgramResult::Failure(ProgramError::InvalidAccountData)
    );
}

#[test]
fn registered_key_signs() {
    // Register a real key end to end, then advance with it.
    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;
    let (sk, pk) = keypair(2);
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let (vector, _) = find_vector_pda(&MAYO2, &pk);
    let mut accounts = vec![
        (payer, Account::new(10_000_000_000, 0, &system_program)),
        (vector, Account::default()),
        (system_program, system_program_account),
    ];
    for transaction in create_initialize_mayo2(&payer, &pk) {
        let result = process_transaction(
            &mollusk,
            &transaction.iter().collect::<Vec<_>>(),
            &accounts,
            &[],
        );
        assert_eq!(result.program_result, TransactionProgramResult::Success);
        accounts = result.resulting_accounts;
    }
    let registered = accounts.iter().find(|(k, _)| *k == vector).unwrap().clone();
    let nonce: [u8; 32] = registered.1.data[..32].try_into().unwrap();
    let digest = advance_vector_digest(&MAYO2, &nonce, &pk, &[], &[], None);
    let advance_ix = create_advance_instruction(&MAYO2, &pk, &sign(&digest, &sk));
    let advanced = mollusk.process_and_validate_instruction_chain(
        &[(&advance_ix, &[Check::success()])],
        &[registered],
    );
    println!("mayo2 advance: {} CUs", advanced.compute_units_consumed);
}

#[test]
fn registration_survives_a_third_party() {
    // Someone else funds the address first, creates the account and grows
    // it part way. They pay its rent, can't make it hold anything but the
    // owner's key, and the owner finishes it from where it is.
    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;
    let (sk, pk) = keypair(5);
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let (owner, attacker) = (Address::new_unique(), Address::new_unique());
    let (vector, _) = find_vector_pda(&MAYO2, &pk);
    let mut accounts = vec![
        (owner, Account::new(10_000_000_000, 0, &system_program)),
        (attacker, Account::new(10_000_000_000, 0, &system_program)),
        (
            vector,
            Account::new(mollusk.sysvars.rent.minimum_balance(0), 0, &system_program),
        ),
        (system_program, system_program_account),
    ];
    let send = |transaction: &[Instruction], accounts: &mut Vec<(Address, Account)>| {
        let result = process_transaction(
            &mollusk,
            &transaction.iter().collect::<Vec<_>>(),
            accounts,
            &[],
        );
        if result.program_result == TransactionProgramResult::Success {
            *accounts = result.resulting_accounts;
        }
        result.program_result
    };
    let account = |accounts: &[(Address, Account)], key| {
        accounts.iter().find(|(k, _)| *k == key).unwrap().1.clone()
    };

    for transaction in &create_initialize_mayo2(&attacker, &pk)[..2] {
        assert_eq!(
            send(transaction, &mut accounts),
            TransactionProgramResult::Success
        );
    }
    let partial = account(&accounts, vector).data;
    assert_eq!(partial.len(), 4 * 10_240);
    assert_eq!(&partial[76..], &stored_identity(&pk)[..partial.len() - 76]);

    // The owner's own plan now fails at its first transaction, which creates.
    let plan = create_initialize_mayo2(&owner, &pk);
    assert_ne!(
        send(&plan[0], &mut accounts),
        TransactionProgramResult::Success
    );

    // Resuming from the account's length finishes it, at no rent to the owner.
    let before = account(&accounts, owner).lamports;
    let rest = resume_initialize_mayo2(&owner, &pk, partial.len());
    assert_eq!(rest.iter().map(Vec::len).sum::<usize>(), 8);
    for transaction in &rest {
        assert_eq!(
            send(transaction, &mut accounts),
            TransactionProgramResult::Success
        );
    }
    assert_eq!(account(&accounts, owner).lamports, before);
    let registered = account(&accounts, vector);
    assert_eq!(&registered.data[76..], &stored_identity(&pk)[..]);
    assert!(resume_initialize_mayo2(&owner, &pk, registered.data.len()).is_empty());

    // And it signs for the owner.
    let nonce: [u8; 32] = registered.data[..32].try_into().unwrap();
    let digest = advance_vector_digest(&MAYO2, &nonce, &pk, &[], &[], None);
    let advance_ix = create_advance_instruction(&MAYO2, &pk, &sign(&digest, &sk));
    mollusk.process_and_validate_instruction_chain(
        &[(&advance_ix, &[Check::success()])],
        &[(vector, registered)],
    );
}

#[test]
fn resume_counts_what_is_left() {
    let (payer, pk) = (Address::new_unique(), random_key(6));
    let left = |len| resume_initialize_mayo2(&payer, &pk, len).concat();
    assert_eq!(left(0), create_initialize_mayo2(&payer, &pk).concat());
    assert_eq!(left(10_240).len(), 11);
    assert_eq!(left(11 * 10_240).len(), 1);
    assert!(left(11 * 10_240)[0].data.len() == 1);
    assert!(left(MAYO2.account_len).is_empty());
}

#[test]
fn advance_before_complete_fails() {
    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;
    let (sk, pk) = keypair(3);
    let (vector, _) = find_vector_pda(&MAYO2, &pk);
    let stored = stored_identity(&pk);
    let digest = advance_vector_digest(&MAYO2, &NONCE, &pk, &[], &[], None);
    let advance_ix = create_advance_instruction(&MAYO2, &pk, &sign(&digest, &sk));
    // After each registration transaction but the last, and one byte short.
    for length in (1..6)
        .map(|i| 76 + i * 2 * 10_240 - 76)
        .chain([MAYO2.account_len - 1])
    {
        let mut account = build_vector_account(NONCE, &MAYO2, &pk, 1, &stored);
        account.data.truncate(length);
        let accounts = [(vector, account)];
        let result = mollusk.process_instruction(&advance_ix, &accounts);
        assert_eq!(
            result.program_result,
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
        assert_eq!(result.resulting_accounts, accounts);
    }
}

/// An account at `NONCE` and the digest an empty advance on it signs.
struct Rejection {
    mollusk: mollusk_svm::Mollusk,
    pk: [u8; MAYO2.identity_len],
    sk: mayo2::SecretKey,
    vector: Address,
    account: Account,
    digest: [u8; 32],
}

impl Rejection {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 600_000;
        let (sk, pk) = keypair(4);
        let (vector, _) = find_vector_pda(&MAYO2, &pk);
        let account = build_vector_account(
            NONCE,
            &MAYO2,
            &pk,
            mollusk.sysvars.rent.minimum_balance(MAYO2.account_len),
            &stored_identity(&pk),
        );
        let digest = advance_vector_digest(&MAYO2, &NONCE, &pk, &[], &[], None);
        Self {
            mollusk,
            pk,
            sk,
            vector,
            account,
            digest,
        }
    }

    fn advance(
        &self,
        signature: &[u8; MAYO2.signature_len],
    ) -> mollusk_svm::result::InstructionResult {
        let ix = create_advance_instruction(&MAYO2, &self.pk, signature);
        self.mollusk
            .process_instruction(&ix, &[(self.vector, self.account.clone())])
    }

    /// The advance fails and leaves the account as it was, and the offline
    /// check agrees.
    fn assert_rejected(&self, signature: &[u8; MAYO2.signature_len]) {
        let result = self.advance(signature);
        assert_eq!(
            result.program_result,
            ProgramResult::Failure(ProgramError::MissingRequiredSignature)
        );
        assert_eq!(
            result.resulting_accounts,
            [(self.vector, self.account.clone())]
        );
        assert_eq!(
            verify_advance_signature(
                AdvanceSigner::new(&MAYO2, &self.pk),
                &NONCE,
                &[],
                &[],
                None,
                signature
            ),
            Err(VerifyError::SignatureInvalid)
        );
    }
}

#[test]
fn advance_empty() {
    let fixture = Rejection::new();
    let signature = sign(&fixture.digest, &fixture.sk);
    assert_eq!(
        verify_advance_signature(
            AdvanceSigner::new(&MAYO2, &fixture.pk),
            &NONCE,
            &[],
            &[],
            None,
            &signature
        ),
        Ok(fixture.digest)
    );
    let stored = stored_identity(&fixture.pk);
    let expected = expected_advanced_data(fixture.digest, &MAYO2, &fixture.pk, &stored);
    let result = fixture.mollusk.process_and_validate_instruction_chain(
        &[(
            &create_advance_instruction(&MAYO2, &fixture.pk, &signature),
            &[
                Check::success(),
                Check::account(&fixture.vector).data(&expected).build(),
            ],
        )],
        &[(fixture.vector, fixture.account.clone())],
    );
    println!("mayo2 advance: {} CUs", result.compute_units_consumed);

    // The nonce moved: the same signature is a replay.
    let replay = fixture.mollusk.process_instruction(
        &create_advance_instruction(&MAYO2, &fixture.pk, &signature),
        &result.resulting_accounts,
    );
    assert_eq!(
        replay.program_result,
        ProgramResult::Failure(ProgramError::MissingRequiredSignature)
    );
}

#[test]
fn advance_flipped_bit_in_each_region_fails() {
    let fixture = Rejection::new();
    let signature = sign(&fixture.digest, &fixture.sk);
    // The encoded vector `s` (215 bytes, its last high nibble included),
    // then the salt.
    for at in [0, 1, 107, 213, 214, 215, 230, 238] {
        for bit in [0, 4, 7] {
            let mut tampered = signature;
            tampered[at] ^= 1 << bit;
            fixture.assert_rejected(&tampered);
        }
    }
}

#[test]
fn advance_signature_over_another_digest_fails() {
    let fixture = Rejection::new();
    fixture.assert_rejected(&sign(&[7; 32], &fixture.sk));
}

#[test]
fn advance_signature_of_another_key_fails() {
    let fixture = Rejection::new();
    let (other, _) = keypair(5);
    fixture.assert_rejected(&sign(&fixture.digest, &other));
}

#[test]
fn advance_unprefixed_signature_fails() {
    // A signature over the bare digest, without `vector:`, authorizes nothing.
    let fixture = Rejection::new();
    let bare = mayo2::sign_with_randomness(&fixture.sk, &fixture.digest, &[1; 24]);
    fixture.assert_rejected(bare.as_bytes());
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    let (sk, pk) = keypair(6);
    let stored = stored_identity(&pk);
    run_round_trip_spl(&MAYO2, &pk, &stored, |nonce, pre, post| {
        let digest = advance_vector_digest(&MAYO2, nonce, &pk, pre, post, None);
        create_advance_instruction(&MAYO2, &pk, &sign(&digest, &sk))
    });
}

#[test]
fn client_encoding_matches_typescript() {
    let pk = [0x88; MAYO2.identity_len];
    let receiver = Address::new_from_array([9; 32]);
    let (pda, bump) = find_vector_pda(&MAYO2, &pk);
    let post = create_passthrough_instruction(
        &MAYO2,
        &pk,
        &[create_withdraw_subinstruction(&MAYO2, &pk, &receiver, 1234)],
    );
    let digest = advance_vector_digest(&MAYO2, &NONCE, &pk, &[], &[post], None);
    assert_eq!(
        pda.to_string(),
        "6mBQ5tjXCNnfiS8hfmhZKLWAnJ5yeFY8L5FWXmQdpKsz"
    );
    assert_eq!(bump, 251);
    assert_eq!(
        digest,
        [
            17, 249, 65, 71, 68, 123, 54, 192, 176, 84, 131, 2, 202, 9, 214, 180, 126, 10, 110, 15,
            236, 53, 65, 171, 208, 121, 143, 164, 25, 109, 142, 174
        ]
    );
}
