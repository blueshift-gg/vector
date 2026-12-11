//! MAYO-2 tests: a proof of concept.
//!
//! The account of a key is created with the 2,928-byte public key, and its
//! verifier adds the key prepared, 119,712 bytes, 1,024 at a time as
//! `Initialize` asks for them. Every `Verify` reads the prepared key in
//! the account.

use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program},
    result::{types::TransactionProgramResult, ProgramResult},
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_mayo2::{Mayo2Pubkey, MAYO2_PREPARED_PUBKEY_LEN};
use solana_program_error::ProgramError;
use vector_core::{
    advance_message, create_advance_instructions, create_initialize_instruction, find_vector_pda,
    AdvanceSigner, VectorAccount,
};
use vector_mayo2::{ID as MAYO2, IDENTITY_LEN, PUBLIC_KEY_LEN};

use crate::common::{mollusk, process_transaction};

/// The most compute one transaction gets.
const TRANSACTION_CU_LIMIT: u64 = 1_400_000;
const FUNDS: u64 = 10_000_000_000;
const WHOLE: usize = VectorAccount::HEADER_LEN + IDENTITY_LEN;

#[repr(align(8))]
struct Prepared([u8; MAYO2_PREPARED_PUBKEY_LEN]);

struct Registration {
    mollusk: Mollusk,
    pk: [u8; PUBLIC_KEY_LEN],
    sk: mayo2::SecretKey,
    vector: Address,
    accounts: Vec<(Address, Account)>,
    first: Instruction,
    later: Instruction,
}

impl Registration {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;
        let (sk, pk) = mayo2::keypair_from_seed(&[7; mayo2::SECRET_KEY_BYTES]);
        let pk = *pk.as_bytes();
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let payer = Address::new_unique();
        let (vector, _) = find_vector_pda(&MAYO2, &pk);
        let first = create_initialize_instruction(&payer, &MAYO2, &pk);
        let mut later = first.clone();
        later.data.truncate(1);
        Self {
            accounts: vec![
                (payer, Account::new(FUNDS, 0, &system_program)),
                (vector, Account::default()),
                (system_program, system_program_account),
                (MAYO2, create_program_account_loader_v3(&MAYO2)),
            ],
            mollusk,
            pk,
            sk,
            vector,
            first,
            later,
        }
    }

    /// An advance of the account as it is, with `signature` flipped at
    /// `flip` if any.
    fn advance(&self, flip: Option<usize>) -> (TransactionProgramResult, u64) {
        let account = self.accounts[1].1.clone();
        let nonce: [u8; 32] = account.data[..32].try_into().unwrap();
        let signer = AdvanceSigner::new(&MAYO2, &self.pk);
        let message = advance_message(&[(signer, nonce)], &[], &[], None, None);
        let mut signature = *mayo2::sign_with_randomness(
            &self.sk,
            &vector_core::signed(&message),
            &[9; mayo2::R_BYTES],
        )
        .as_bytes();
        if let Some(at) = flip {
            signature[at] ^= 1;
        }
        let advance = create_advance_instructions(&message, &[(signer, &signature)], None);
        let bytes: usize = advance
            .iter()
            .map(|ix| ix.data.len() + ix.accounts.len() + 4)
            .sum();
        println!("mayo2 advance: {bytes} bytes of instructions");
        let result = process_transaction(
            &self.mollusk,
            &advance.iter().collect::<Vec<_>>(),
            &[(self.vector, account)],
            &[],
        );
        (result.program_result, result.compute_units_consumed)
    }
}

/// `Initialize` until the account is whole, an instruction at a time. The
/// account then holds the public key and the key prepared, byte for byte
/// as `solana-mayo2` prepares it off chain. It cannot advance before the
/// last one; after it, a signature of its key advances and a tampered one
/// does not.
#[test]
fn register_then_advance() {
    let mut registration = Registration::new();
    let mut costs = vec![];
    let mut call = registration.first.clone();
    loop {
        let result = registration
            .mollusk
            .process_instruction(&call, &registration.accounts);
        if result.program_result
            == ProgramResult::Failure(solana_program_error::ProgramError::AccountAlreadyInitialized)
        {
            break;
        }
        assert_eq!(result.program_result, ProgramResult::Success);
        registration.accounts = result.resulting_accounts;
        let account = &registration.accounts[1].1;
        println!(
            "mayo2 initialize {}: {} CUs, account {} bytes",
            costs.len(),
            result.compute_units_consumed,
            account.data.len()
        );
        costs.push(result.compute_units_consumed);
        if account.data[..32] == [0; 32] {
            // Its `Verify` fails while the key is short, its `Advance`
            // while there is no nonce.
            assert!(matches!(
                registration.advance(None).0,
                TransactionProgramResult::Failure(..)
            ));
        }
        call = registration.later.clone();
    }

    // How few transactions the instructions pack into.
    let (mut transactions, mut used) = (1, 0);
    for cost in &costs {
        if used + cost > TRANSACTION_CU_LIMIT {
            transactions += 1;
            used = 0;
        }
        used += cost;
    }
    println!(
        "mayo2 registration: {} instructions, {} CUs, {} transactions, largest {} CUs",
        costs.len(),
        costs.iter().sum::<u64>(),
        transactions,
        costs.iter().max().unwrap()
    );

    let account = registration.accounts[1].1.clone();
    assert_eq!(account.data.len(), WHOLE);
    let rent = registration.mollusk.sysvars.rent.minimum_balance(WHOLE);
    assert_eq!(account.lamports, rent);
    println!("mayo2 account: {WHOLE} bytes, {rent} lamports");
    let mut prepared = Box::new(Prepared([0; MAYO2_PREPARED_PUBKEY_LEN]));
    Mayo2Pubkey::from_ref(&registration.pk)
        .prepare_into(&mut prepared.0)
        .unwrap();
    assert!(
        account.data[VectorAccount::HEADER_LEN..]
            == [&registration.pk[..], &prepared.0[..]].concat()
    );

    for at in [0, 100, 238] {
        assert!(matches!(
            registration.advance(Some(at)).0,
            TransactionProgramResult::Failure(0, _)
        ));
    }
    let (advanced, units) = registration.advance(None);
    assert_eq!(advanced, TransactionProgramResult::Success);
    println!("mayo2 advance: {units} CUs");

    // What each `Expand` costs on its own, at every length of the account.
    let expand = Instruction {
        program_id: MAYO2,
        accounts: vec![AccountMeta::new_readonly(registration.vector, false)],
        data: vec![],
    };
    let mut pieces: Vec<u64> = (VectorAccount::HEADER_LEN + PUBLIC_KEY_LEN..WHOLE)
        .step_by(1_024)
        .map(|len| {
            let mut partial = account.clone();
            partial.data.truncate(len);
            let result = registration
                .mollusk
                .process_instruction(&expand, &[(registration.vector, partial)]);
            assert_eq!(result.program_result, ProgramResult::Success);
            result.compute_units_consumed
        })
        .collect();
    pieces.sort_unstable();
    println!(
        "mayo2 expand: {} pieces, min {} median {} max {} total {} CUs",
        pieces.len(),
        pieces[0],
        pieces[pieces.len() / 2],
        pieces[pieces.len() - 1],
        pieces.iter().sum::<u64>()
    );
}

/// A first `Initialize` carrying the public key and then bytes of the
/// caller's choosing never makes an account: the verifier expands only an
/// account created with exactly the public key. 7,200 extra bytes are the
/// most an account's first 10 KiB leaves room for.
#[test]
fn an_account_created_with_more_than_the_public_key_never_completes() {
    for extra in [1, 1024, 7200] {
        let mut registration = Registration::new();
        let mut key = registration.pk.to_vec();
        key.resize(key.len() + extra, 0);
        let (vector, _) = find_vector_pda(&MAYO2, &key);
        registration.accounts[1].0 = vector;
        let mut first = registration.first.clone();
        first.accounts[1].pubkey = vector;
        first.data = [&first.data[..1], &key].concat();
        let mut later = registration.later.clone();
        later.accounts[1].pubkey = vector;

        let result = registration
            .mollusk
            .process_instruction(&first, &registration.accounts);
        if result.program_result.is_ok() {
            // No room for an `Expand` in the first call: every later one
            // refuses, and the account never gets a nonce.
            let result = registration
                .mollusk
                .process_instruction(&later, &result.resulting_accounts);
            assert_eq!(
                result.program_result,
                mollusk_svm::result::ProgramResult::Failure(ProgramError::InvalidAccountData)
            );
            continue;
        }
        assert_eq!(
            result.program_result,
            mollusk_svm::result::ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
}
