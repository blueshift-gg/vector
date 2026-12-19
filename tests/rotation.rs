//! Full transaction execution: stable PDA, current-key authority and rollback,
//! for the keys that rotate.

use crate::keys::Owner;
use mollusk_svm::result::{types::TransactionProgramResult, Check};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use solana_xmss as xmss;
use vector_signer::{
    create_close_instruction, create_withdraw_instruction, execute, VectorAccount, VectorError,
    ID as PROGRAM_ID,
};
use vector_testing::{outer_signer, NEVER_EXPIRES};

use crate::common::{
    account_len, advance, build_vector_account, mollusk, passthrough, process_transaction,
    with_state_len, NONCE,
};
use crate::keys::{state_len, xmss, xmss_identity, XMSS};

/// Where the identity starts in the account: after the header.
const KEY: usize = VectorAccount::HEADER_LEN;

/// What that account holds once it moved to `nonce`, holding `stored`.
fn data(nonce: [u8; 32], verifier: &Address, identity: &[u8], stored: &[u8]) -> Vec<u8> {
    account(nonce, verifier, identity, 0, stored).data
}

/// The account of `verifier`, a key that changes as it signs, at `nonce`.
fn account(
    nonce: [u8; 32],
    verifier: &Address,
    identity: &[u8],
    lamports: u64,
    stored: &[u8],
) -> Account {
    let account = build_vector_account(nonce, verifier, identity, lamports, stored);
    with_state_len(account, state_len(verifier))
}

#[test]
fn xmss_moves_its_leaf_without_moving_the_account() {
    let mut seed = 1;
    let key = xmss::hazmat::SecretKey::generate(fill(&mut seed)).unwrap();
    let public = key.verifying_key().to_bytes();
    let [mut r1, mut r2] = [2, 3];
    let one = xmss(&public, 0, |digest| {
        Ok(key.sign_at(0, digest, fill(&mut r1))?.as_bytes().to_vec())
    });
    let two = xmss(&public, 1, |digest| {
        Ok(key.sign_at(1, digest, fill(&mut r2))?.as_bytes().to_vec())
    });
    round_trip(
        &XMSS,
        &xmss_identity(&public, 0),
        [one, two],
        [&xmss_identity(&public, 1), &xmss_identity(&public, 2)],
    );
}

/// `one` signs a withdrawal, and the account then holds `stored[0]`; `two`
/// signs after it, and the account then holds `stored[1]`.
fn round_trip(
    verifier: &Address,
    identity: &[u8],
    [mut one, mut two]: [Owner; 2],
    [stored_second, stored_third]: [&[u8]; 2],
) {
    let vector = one.account.address();
    let payer = outer_signer();
    let mollusk = mollusk();
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(identity));
    let receiver = Address::new_unique();
    let accounts = vec![
        (
            vector,
            account(NONCE, verifier, identity, rent + 5_000_000, identity),
        ),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    let withdraw = create_withdraw_instruction(&vector, &receiver, 3_000_000);
    // The key changes in the `Advance`; the CPI still signs as the same
    // account.
    let options = NEVER_EXPIRES;
    let executed = execute(&mut [one.at(NONCE)], &payer, &[withdraw], &options).unwrap();
    let (transaction, digest) = (executed.instructions, executed.digest);

    // Without an `Advance`, nothing rotates and nothing moves.
    let result = process_transaction(&mollusk, &transaction[2..], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, VectorError::NotAdvanced.into())
    );
    assert_eq!(result.resulting_accounts, accounts);
    let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
    assert_eq!(result.program_result, TransactionProgramResult::Success);
    let rotated = result.resulting_accounts;
    let account = &rotated.iter().find(|(key, _)| *key == vector).unwrap().1;
    assert_eq!(
        account.data,
        data(digest, verifier, identity, stored_second)
    );
    assert_eq!(account.lamports, rent + 2_000_000);
    assert_eq!(
        rotated
            .iter()
            .find(|(key, _)| *key == receiver)
            .unwrap()
            .1
            .lamports,
        4_000_000
    );

    // Its leaf has signed.
    let replay = process_transaction(&mollusk, &transaction, &rotated, &[]);
    assert_eq!(
        replay.program_result,
        TransactionProgramResult::Failure(0, ProgramError::Custom(0x100))
    );
    assert_eq!(replay.resulting_accounts, rotated);

    // The next key signs exactly once. A failed action must roll back both
    // the new key and nonce, allowing these exact bytes to be retried.
    // More than the account holds.
    let withdraw = create_withdraw_instruction(&vector, &receiver, rent + 3_000_000);
    let executed = execute(&mut [two.at(digest)], &payer, &[withdraw], &options).unwrap();
    let (next_transaction, next_message) = (executed.instructions, executed.digest);
    let failed = process_transaction(&mollusk, &next_transaction, &rotated, &[]);
    assert_eq!(
        failed.program_result,
        TransactionProgramResult::Failure(2, ProgramError::InsufficientFunds)
    );
    assert_eq!(failed.resulting_accounts, rotated);

    // Supply the missing funds, then rebroadcast without signing again.
    let mut funded = rotated.clone();
    funded
        .iter_mut()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1
        .lamports += rent + 2_000_000;
    let retry = process_transaction(&mollusk, &next_transaction, &funded, &[]);
    assert_eq!(retry.program_result, TransactionProgramResult::Success);
    let account = &retry
        .resulting_accounts
        .iter()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1;
    assert_eq!(
        account.data,
        data(next_message, verifier, identity, stored_third)
    );
    assert_eq!(account.lamports, rent + 1_000_000);
}

/// Fills with a fixed stream: these keys are for tests only.
pub(crate) fn fill(
    state: &mut u64,
) -> impl FnMut(&mut [u8]) -> Result<(), xmss::SigningError> + '_ {
    move |bytes| {
        for byte in bytes {
            *state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (*state >> 56) as u8;
        }
        Ok(())
    }
}

/// The digest covers each signer's update. A relayer that puts another
/// lowest leaf in the `Verify` is refused, and the leaf stays: XMSS's
/// verifier binds the update to the leaf that signed, and the digest covers
/// it besides.
#[test]
fn an_update_changed_after_signing_is_refused() {
    let mut seed = 7;
    let key = xmss::hazmat::SecretKey::generate(fill(&mut seed)).unwrap();
    let public = key.verifying_key().to_bytes();
    let identity = xmss_identity(&public, 0);
    let mut signer = xmss(&public, 0, |digest| {
        Ok(key.sign_at(0, digest, fill(&mut seed))?.as_bytes().to_vec())
    });
    let vector = signer.account.address();
    let accounts = [(
        vector,
        account(NONCE, &XMSS, &identity, 10_000_000, &identity),
    )];
    let mut advance = advance(&mut [signer.at(NONCE)], &[]).instructions;
    // The next leaf, after the number of updates, its offset and length.
    advance[0].data[5..9].copy_from_slice(&9u32.to_le_bytes());
    let result = process_transaction(&mollusk(), &advance, &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, ProgramError::InvalidArgument)
    );
    assert_eq!(result.resulting_accounts, accounts);
}

/// A key signed over a nonce account rotates too: the leaf moves and the
/// nonce account moves. The program cannot see a second signature by the
/// same leaf over another nonce account, so a signer must never make one;
/// once the first has landed, its verifier refuses the second, by the leaf
/// the account holds now.
#[test]
fn a_key_rotates_over_a_nonce_account_and_its_second_signature_is_refused() {
    let mut seed = 7;
    let key = xmss::hazmat::SecretKey::generate(fill(&mut seed)).unwrap();
    let public = key.verifying_key().to_bytes();
    let identity = xmss_identity(&public, 0);
    let mut signer = xmss(&public, 0, |digest| {
        Ok(key.sign_at(0, digest, fill(&mut seed))?.as_bytes().to_vec())
    });
    let vector = signer.account.address();
    // Past the slot the nonce accounts were created in.
    let mollusk = crate::common::at(5);
    let nonces = [Address::new_unique(), Address::new_unique()];
    let first = [0x11; 32];
    let nonce_account = Account {
        lamports: 1_500_000,
        data: [&first[..], vector.as_ref(), &0u64.to_le_bytes()].concat(),
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    };
    let accounts = [
        (
            vector,
            account(NONCE, &XMSS, &identity, 10_000_000, &identity),
        ),
        (nonces[0], nonce_account.clone()),
        (nonces[1], nonce_account),
    ];
    // The same leaf, over each nonce account. Signing twice with a leaf is
    // what a signer must never do.
    let [landed, second] = nonces.map(|nonce| {
        let mut approval = signer.at(NONCE);
        approval.approval.nonce_account = Some((nonce, first));
        let executed = advance(&mut [approval], &[]);
        (executed.instructions, executed.digest)
    });

    let result = process_transaction(&mollusk, &landed.0, &accounts, &[]);
    assert_eq!(result.program_result, TransactionProgramResult::Success);
    let after = result.resulting_accounts;
    assert_eq!(
        after[0].1.data,
        data(NONCE, &XMSS, &identity, &xmss_identity(&public, 1))
    );
    assert_eq!(after[1].1.data[..32], landed.1);
    assert_eq!(after[2], accounts[2]);

    let result = process_transaction(&mollusk, &second.0, &after, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, ProgramError::Custom(0x100))
    );
    assert_eq!(result.resulting_accounts, after);
}

#[test]
fn xmss_account_closes() {
    let mut seed = 8;
    let key = xmss::hazmat::SecretKey::generate(fill(&mut seed)).unwrap();
    let public = key.verifying_key().to_bytes();
    let signer = xmss(&public, 0, |digest| {
        Ok(key.sign_at(0, digest, fill(&mut seed))?.as_bytes().to_vec())
    });
    closes(&XMSS, &xmss_identity(&public, 0), signer);
}

/// `Close` empties the account like any other. Created again, it starts over
/// at its first key (and, for XMSS, leaf 0) with a fresh nonce, so no advance
/// signed before verifies: only a signer that kept its record of used keys
/// and leaves may sign for it.
fn closes(verifier: &Address, identity: &[u8], mut signer: Owner) {
    let mollusk = mollusk();
    let lamports = mollusk.sysvars.rent.minimum_balance(account_len(identity)) + 5_000_000;
    let receiver = Address::new_unique();
    let vector = signer.account.address();
    let close = passthrough(
        &mut [signer.at(NONCE)],
        &[create_close_instruction(&vector, &receiver)],
    );
    let result = process_transaction(
        &mollusk,
        &advance(&mut [signer.at(NONCE)], &[close]).instructions,
        &[
            (
                vector,
                account(NONCE, verifier, identity, lamports, identity),
            ),
            (receiver, Account::new(1_000_000, 0, &Address::default())),
        ],
        &[
            Check::success(),
            Check::account(&vector).lamports(0).build(),
            Check::account(&receiver)
                .lamports(1_000_000 + lamports)
                .build(),
        ],
    );
    assert_eq!(result.program_result, TransactionProgramResult::Success);

    // Created again: the first key, leaf 0 and a nonce it never held.
    let (system, system_account) = mollusk_svm::program::keyed_account_for_system_program();
    let payer = outer_signer();
    let created = mollusk.process_and_validate_instruction(
        &signer.account.initialize(&payer).unwrap()[0],
        &[
            (payer, Account::new(1_000_000_000, 0, &system)),
            (vector, Account::default()),
            (system, system_account),
            (
                *verifier,
                mollusk_svm::program::create_program_account_loader_v3(verifier),
            ),
        ],
        &[Check::success()],
    );
    let data = &created.get_account(&vector).unwrap().data;
    assert_eq!(&data[KEY..], identity);
    assert_ne!(&data[..32], &NONCE[..]);
}
