//! Nonce accounts: more nonces for one vector, each its own chain, so the
//! transactions of a key that never changes land in any order and its key
//! still signs. Moving the vector's own nonce cancels them all.

use crate::keys::Owner;
use ed25519_dalek::SigningKey;
use mollusk_svm::result::types::TransactionProgramResult;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use vector_signer::{
    create_close_instruction, create_close_nonce_instruction, create_initialize_nonce_instruction,
    create_withdraw_instruction, Executed, NonceAccount, VectorError, ID as PROGRAM_ID,
};

use crate::common::{
    advance, at, build_vector_account, passthrough, process_transaction, NONCE, RENT,
};
use crate::keys::{ed25519, ed25519_pubkey, ED25519};

const FUNDS: u64 = 10_000_000_000;

/// The nonce accounts' first nonce, any value but the vector's.
const FIRST: [u8; 32] = [0x11; 32];

/// A nonce account of `vector` holding `nonce`, created in slot 0.
fn nonce_account(vector: &Address, nonce: [u8; 32]) -> Account {
    Account {
        lamports: RENT,
        data: [&nonce[..], vector.as_ref(), &0u64.to_le_bytes()].concat(),
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

/// The nonce `address` holds: a nonce account's, or a vector's own.
fn nonce_of(accounts: &[(Address, Account)], address: &Address) -> [u8; 32] {
    account(accounts, address).data[..32].try_into().unwrap()
}

fn account<'a>(accounts: &'a [(Address, Account)], address: &Address) -> &'a Account {
    &accounts.iter().find(|(key, _)| key == address).unwrap().1
}

struct World {
    key: SigningKey,
    vector: Address,
    receiver: Address,
    nonces: [Address; 2],
    accounts: Vec<(Address, Account)>,
}

impl World {
    /// An Ed25519 vector at `NONCE`, with two nonce accounts at `FIRST`.
    fn new() -> Self {
        let key = SigningKey::from_bytes(&[5; 32]);
        let identity = ed25519_pubkey(&key);
        let vector = ed25519(&key).account.address();
        let receiver = Address::new_unique();
        let nonces = [0x40, 0x41].map(|byte| Address::new_from_array([byte; 32]));
        let mut accounts = vec![
            (
                vector,
                build_vector_account(NONCE, &ED25519, &identity, FUNDS, &identity),
            ),
            (receiver, Account::new(1_000_000, 0, &Address::default())),
        ];
        accounts.extend(nonces.map(|nonce| (nonce, nonce_account(&vector, FIRST))));
        Self {
            key,
            vector,
            receiver,
            nonces,
            accounts,
        }
    }

    fn signer(&self) -> Owner<'static> {
        ed25519(&self.key)
    }

    /// A `Passthrough` running `instruction` as the vector.
    fn passthrough(&self, instruction: Instruction) -> Instruction {
        passthrough(&mut [self.signer().at(NONCE)], &[instruction])
    }

    /// A `Passthrough` withdrawing `lamports` to the receiver.
    fn withdraw(&self, lamports: u64) -> Instruction {
        self.passthrough(create_withdraw_instruction(
            &self.vector,
            &self.receiver,
            lamports,
        ))
    }

    /// `after`, signed over the vector's own nonce, or over `nonce_account`
    /// and what it holds.
    fn sign(&self, nonce_account: Option<(Address, [u8; 32])>, after: &[Instruction]) -> Executed {
        let mut signer = self.signer();
        let mut approval = signer.at(NONCE);
        approval.approval.nonce_account = nonce_account;
        let mut signers = [approval];
        advance(&mut signers, after)
    }

    /// Run `transaction` in slot 1, after the nonce accounts' creation.
    fn run(
        &self,
        transaction: &[Instruction],
        accounts: &[(Address, Account)],
    ) -> (TransactionProgramResult, Vec<(Address, Account)>) {
        let result = process_transaction(&at(1), transaction, accounts, &[]);
        (result.program_result, result.resulting_accounts)
    }

    /// `transaction` must fail with `error` at instruction `index`, and
    /// change nothing.
    fn refused(
        &self,
        transaction: &[Instruction],
        accounts: &[(Address, Account)],
        index: usize,
        error: ProgramError,
    ) {
        let (result, after) = self.run(transaction, accounts);
        assert_eq!(result, TransactionProgramResult::Failure(index, error));
        assert_eq!(after, accounts);
    }
}

#[test]
fn initialize_nonce_makes_a_created_account_a_nonce_account() {
    let world = World::new();
    let failure = |error| mollusk_svm::result::ProgramResult::Failure(error);
    let nonce = Address::new_from_array([7; 32]);
    // As the System `create_account` leaves it.
    let created = Account::new(RENT, NonceAccount::LEN, &PROGRAM_ID);
    let accounts = vec![(nonce, created), world.accounts[0].clone()];
    let init = create_initialize_nonce_instruction(&nonce, &world.vector);

    let result = at(5).process_instruction(&init, &accounts);
    assert!(result.program_result.is_ok(), "{:?}", result.program_result);
    let data = &result.get_account(&nonce).unwrap().data;
    assert_eq!(data[32..64], world.vector.to_bytes());
    assert_eq!(data[64..], 5u64.to_le_bytes());
    println!("initialize nonce: {} CUs", result.compute_units_consumed);
    // The first nonce takes in the slot: created again in another slot, the
    // account starts somewhere new.
    let again = at(6).process_instruction(&init, &accounts);
    assert_ne!(again.get_account(&nonce).unwrap().data[..32], data[..32]);

    // Once only.
    assert_eq!(
        at(5)
            .process_instruction(&init, &result.resulting_accounts)
            .program_result,
        failure(ProgramError::AccountAlreadyInitialized)
    );

    // The nonce account signs, so no one initializes it between its
    // creation and its owner's InitializeNonce.
    let mut unsigned = init.clone();
    unsigned.accounts[0].is_signer = false;
    assert_eq!(
        at(5)
            .process_instruction(&unsigned, &accounts)
            .program_result,
        failure(ProgramError::MissingRequiredSignature)
    );

    // For an account that is not a vector.
    let mut stranger = accounts.clone();
    stranger[1].1.owner = Address::new_unique();
    assert_eq!(
        at(5).process_instruction(&init, &stranger).program_result,
        failure(ProgramError::InvalidAccountOwner)
    );
}

/// `InitializeNonce` runs only at the top: inside a `Passthrough`, an
/// address the vector signs as could be the one that signs for the nonce
/// account.
#[test]
fn initialize_nonce_is_refused_inside_a_passthrough() {
    let world = World::new();
    // On the curve: a transaction's signer.
    let nonce = Address::new_from_array(ed25519_pubkey(&SigningKey::from_bytes(&[7; 32])));
    let mut accounts = world.accounts.clone();
    accounts.push((nonce, Account::new(RENT, NonceAccount::LEN, &PROGRAM_ID)));
    // The SDK runs a `Passthrough` only for a vector that signs in it.
    let init = passthrough(
        &mut [world.signer().at(NONCE)],
        &[
            create_withdraw_instruction(&world.vector, &world.receiver, 0),
            create_initialize_nonce_instruction(&nonce, &world.vector),
        ],
    );
    let transaction = world.sign(None, &[init]).instructions;
    world.refused(&transaction, &accounts, 2, VectorError::NotTopLevel.into());
}

/// A nonce account neither signs nor closes in the slot it was created in,
/// so it is never closed and created again at a nonce it held.
#[test]
fn a_nonce_account_waits_out_its_creation_slot() {
    let world = World::new();
    let [zero, _] = world.nonces;
    let advance = world.sign(Some((zero, FIRST)), &[]).instructions;
    let close = world.passthrough(create_close_nonce_instruction(
        &world.vector,
        &zero,
        &world.receiver,
    ));
    let close = world.sign(None, &[close]).instructions;

    for (transaction, index) in [(&advance, 1), (&close, 2)] {
        let result = process_transaction(&at(0), transaction, &world.accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(index, VectorError::FreshNonce.into())
        );
        let (result, _) = world.run(transaction, &world.accounts);
        assert_eq!(result, TransactionProgramResult::Success);
    }
}

#[test]
fn transactions_over_different_nonce_accounts_land_in_any_order() {
    let world = World::new();
    let [zero, one] = world.nonces;
    let over_zero = world.sign(Some((zero, FIRST)), &[world.withdraw(1_000_000_000)]);
    let over_one = world.sign(Some((one, FIRST)), &[world.withdraw(2_000_000_000)]);

    let mut accounts = world.accounts.clone();
    for (executed, holder) in [(&over_one, one), (&over_zero, zero)] {
        let (transaction, digest) = (&executed.instructions, executed.digest);
        let before = accounts.clone();
        let outcome = process_transaction(&at(1), transaction, &accounts, &[]);
        println!(
            "ed25519 advance + withdraw over a nonce account: {} CUs",
            outcome.compute_units_consumed
        );
        let (result, after) = (outcome.program_result, outcome.resulting_accounts);
        assert_eq!(result, TransactionProgramResult::Success);
        // Only the nonce it signed over moved; the vector's stayed.
        for address in [world.vector, zero, one] {
            let expected = if address == holder {
                digest
            } else {
                nonce_of(&before, &address)
            };
            assert_eq!(nonce_of(&after, &address), expected);
        }
        // Its signature still verifies; the digest is another now, of
        // the nonce that moved, and the `Advance` refuses.
        world.refused(
            transaction,
            &after,
            1,
            ProgramError::MissingRequiredSignature,
        );
        accounts = after;
    }
    assert_eq!(
        account(&accounts, &world.receiver).lamports,
        1_000_000 + 3_000_000_000
    );
}

#[test]
fn a_nonce_account_serves_its_own_vector_only() {
    let world = World::new();
    let [zero, one] = world.nonces;

    // Nonce account 0 says it belongs to another vector.
    let mut accounts = world.accounts.clone();
    accounts[2].1 = nonce_account(&Address::new_unique(), FIRST);
    let transaction = world.sign(Some((zero, FIRST)), &[]).instructions;
    world.refused(&transaction, &accounts, 1, VectorError::ForeignNonce.into());

    // A copy of nonce account 0 that the program does not own: anyone could
    // write it back to a nonce already used, so it is not a nonce account:
    // it is listed as a signer, and has no `Verify`.
    let mut accounts = world.accounts.clone();
    accounts[2].1.owner = Address::new_unique();
    world.refused(
        &transaction,
        &accounts,
        1,
        ProgramError::MissingRequiredSignature,
    );

    // A signature over nonce account 0, sent with nonce account 1, whose
    // nonce differs.
    let mut accounts = world.accounts.clone();
    accounts[3].1 = nonce_account(&world.vector, [0x22; 32]);
    let mut swapped = transaction.clone();
    swapped[1].accounts[1].pubkey = one;
    world.refused(
        &swapped,
        &accounts,
        1,
        ProgramError::MissingRequiredSignature,
    );

    // Closing another vector's nonce account.
    let mut accounts = world.accounts.clone();
    accounts[2].1 = nonce_account(&Address::new_unique(), FIRST);
    let close = world.passthrough(create_close_nonce_instruction(
        &world.vector,
        &zero,
        &world.receiver,
    ));
    let transaction = world.sign(None, &[close]).instructions;
    world.refused(&transaction, &accounts, 2, VectorError::ForeignNonce.into());

    // Closing another program's account that reads as the vector's nonce
    // account.
    let mut accounts = world.accounts.clone();
    accounts[2].1.owner = Address::new_unique();
    world.refused(
        &transaction,
        &accounts,
        2,
        ProgramError::InvalidAccountOwner,
    );
}

/// The digest takes in the nonce each signer signs over, so `Advance`
/// takes a signature only over the nonce it moves. Each `Verify` here
/// passes, over a digest the key did sign: it is the `Advance`, the second
/// instruction, that makes another digest and refuses.
#[test]
fn advance_refuses_a_signature_over_another_nonce_than_it_moves() {
    let world = World::new();
    let [zero, one] = world.nonces;
    let refused = |transaction: &[Instruction]| {
        world.refused(
            transaction,
            &world.accounts,
            1,
            ProgramError::MissingRequiredSignature,
        )
    };

    // On the digest of another transaction, as its `Verify` would be.
    let other = world.sign(None, &[world.withdraw(1)]).instructions;
    let mut another_message = world.sign(None, &[]).instructions;
    another_message[0] = other[0].clone();
    refused(&another_message);

    // Over nonce account 1, where the `Advance` lists nonce account 0: both
    // hold the same nonce, and the digest covers which one is listed.
    let mut another_nonce_account = world.sign(Some((one, FIRST)), &[]).instructions;
    another_nonce_account[1].accounts[1].pubkey = zero;
    refused(&another_nonce_account);

    // Over a nonce account, where the `Advance` lists none.
    let mut a_nonce_account = world.sign(Some((zero, FIRST)), &[]).instructions;
    a_nonce_account[1].accounts.remove(1);
    refused(&a_nonce_account);

    // Over the vector's own nonce, where the `Advance` lists a nonce account.
    let mut own_nonce = world.sign(None, &[]).instructions;
    own_nonce[1]
        .accounts
        .insert(1, AccountMeta::new(zero, false));
    refused(&own_nonce);

    // Over the nonce account listed, at a nonce it does not hold.
    refused(&world.sign(Some((zero, NONCE)), &[]).instructions);
}

/// A verifier reads a `Verify`'s vector and digest, and takes any accounts
/// after them. The digest covers them: one added after the signature is
/// refused by `Advance`, over the vector's nonce or a nonce account, and
/// nothing changes (see
/// `the_digest_covers_a_verify_but_its_address_and_the_signature`).
#[test]
fn advance_refuses_an_account_added_to_a_verify() {
    let world = World::new();
    let [zero, _] = world.nonces;
    for nonce_account in [None, Some((zero, FIRST))] {
        let transaction = world.sign(nonce_account, &[world.withdraw(1)]).instructions;
        let mut with_more = transaction.clone();
        with_more[0]
            .accounts
            .push(AccountMeta::new_readonly(world.receiver, false));
        assert_eq!(
            world.run(&transaction, &world.accounts).0,
            TransactionProgramResult::Success
        );
        let (result, accounts) = world.run(&with_more, &world.accounts);
        assert_eq!(
            result,
            TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
        );
        assert_eq!(accounts, world.accounts);
    }
}

/// A vector is listed once in an `Advance`: its one signature is over the
/// whole transaction. Listed twice, over its own nonce or over two of its
/// nonce accounts, the `Advance` refuses it.
#[test]
fn advance_refuses_a_vector_listed_twice() {
    let world = World::new();
    let [zero, one] = world.nonces;
    for nonce_accounts in [[None; 2], [Some((zero, FIRST)), Some((one, FIRST))]] {
        // Each signs alone, and one `Advance` then lists both. Both `Verify`s
        // pass.
        let [first, second] =
            nonce_accounts.map(|nonce_account| world.sign(nonce_account, &[]).instructions);
        let mut transaction = vec![first[0].clone(), second[0].clone(), first[1].clone()];
        let listed = second[1].accounts.split_last().unwrap().1;
        transaction[2].accounts.splice(0..0, listed.iter().cloned());
        world.refused(
            &transaction,
            &world.accounts,
            2,
            VectorError::ListedTwice.into(),
        );
    }
}

/// A nonce account moves one vector's nonce: listed under another signer
/// too, the `Advance` refuses it as that signer's, so one nonce never moves
/// for two signatures. The SDK refuses to build it: each signs alone here,
/// and one `Advance` then lists both.
#[test]
fn advance_refuses_a_nonce_account_listed_under_two_signers() {
    let world = World::new();
    let [zero, _] = world.nonces;
    let other = SigningKey::from_bytes(&[6; 32]);
    let identity = ed25519_pubkey(&other);
    let mut accounts = world.accounts.clone();
    accounts.push((
        ed25519(&other).account.address(),
        build_vector_account(NONCE, &ED25519, &identity, FUNDS, &identity),
    ));
    let sign = |mut signer: Owner<'static>| {
        let mut approval = signer.at(NONCE);
        approval.approval.nonce_account = Some((zero, FIRST));
        advance(&mut [approval], &[]).instructions
    };
    let [first, second] = [world.signer(), ed25519(&other)].map(sign);
    let mut transaction = vec![first[0].clone(), second[0].clone(), first[1].clone()];
    let listed = second[1].accounts.split_last().unwrap().1;
    transaction[2].accounts.splice(0..0, listed.iter().cloned());
    world.refused(&transaction, &accounts, 2, VectorError::ForeignNonce.into());
}

/// Moving the vector's own nonce, with one entry, cancels every signature
/// outstanding over it and over every nonce account of the vector.
#[test]
fn moving_the_vectors_nonce_cancels_every_nonce_account() {
    let world = World::new();
    let [zero, one] = world.nonces;
    let outstanding: Vec<_> = [None, Some((zero, FIRST)), Some((one, FIRST))]
        .into_iter()
        .map(|nonce| world.sign(nonce, &[world.withdraw(1)]).instructions)
        .collect();

    let cancel = world.sign(None, &[]);
    let moved = cancel.digest;
    let (result, after) = world.run(&cancel.instructions, &world.accounts);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(nonce_of(&after, &world.vector), moved);
    for transaction in &outstanding {
        world.refused(
            transaction,
            &after,
            1,
            ProgramError::MissingRequiredSignature,
        );
    }

    // The nonce accounts did not move; signed over the vector's new nonce,
    // they work again.
    let mut signer = world.signer();
    let mut approval = signer.at(moved);
    approval.approval.nonce_account = Some((zero, FIRST));
    let resigned = advance(&mut [approval], &[world.withdraw(1)]);
    let (result, _) = world.run(&resigned.instructions, &after);
    assert_eq!(result, TransactionProgramResult::Success);
}

/// `Close` with a nonce account sends that account's lamports, not the
/// vector's, and removes it.
#[test]
fn close_closes_a_nonce_account() {
    let world = World::new();
    let [zero, _] = world.nonces;
    let close = world.passthrough(create_close_nonce_instruction(
        &world.vector,
        &zero,
        &world.receiver,
    ));
    let transaction = world.sign(None, &[close]).instructions;
    let (result, after) = world.run(&transaction, &world.accounts);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account(&after, &zero).lamports, 0);
    assert_eq!(account(&after, &world.receiver).lamports, 1_000_000 + RENT);
    assert_eq!(account(&after, &world.vector).lamports, FUNDS);
}

/// `Close` takes a vector and a receiver, and `CloseNonce` a vector as its
/// signer. A nonce account's own keypair can sign an instruction, and
/// closes nothing with it.
#[test]
fn close_and_close_nonce_act_for_a_vector_only() {
    let world = World::new();
    let [zero, one] = world.nonces;

    // `Close` with a third account: it closes a vector, never that account.
    let mut close = create_close_instruction(&world.vector, &world.receiver);
    close.accounts.push(AccountMeta::new(zero, false));
    let transaction = world.sign(None, &[world.passthrough(close)]).instructions;
    world.refused(
        &transaction,
        &world.accounts,
        2,
        ProgramError::NotEnoughAccountKeys,
    );

    // A nonce account signing as the vector: to close itself as one, or to
    // close another nonce account.
    let mut close = create_close_instruction(&world.vector, &world.receiver);
    let mut close_nonce = create_close_nonce_instruction(&world.vector, &one, &world.receiver);
    for instruction in [&mut close, &mut close_nonce] {
        instruction.accounts[0] = AccountMeta::new(zero, true);
        let result = at(1).process_instruction(instruction, &world.accounts);
        assert_eq!(
            result.program_result,
            mollusk_svm::result::ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
}

/// One instruction run alone in slot 1. Mollusk takes the signer flags as
/// given, so a vector signs here without a `Passthrough`.
fn alone(
    instruction: &Instruction,
    accounts: &[(Address, Account)],
) -> (mollusk_svm::result::ProgramResult, Vec<(Address, Account)>) {
    let result = at(1).process_instruction(instruction, accounts);
    (result.program_result, result.resulting_accounts)
}

/// The runtime gives the program one account for every position that names
/// it, and the program borrows account data without the borrow checks. So
/// each instruction is run with one account in two of the positions it
/// reads or writes. Each is refused, or does what it does with two
/// accounts, and never writes through both.
#[test]
fn one_account_in_two_positions_is_refused_or_harmless() {
    use mollusk_svm::result::ProgramResult::{Failure, Success, UnknownError};
    use solana_instruction::error::InstructionError::UnbalancedInstruction;

    let world = World::new();
    let [zero, one] = world.nonces;
    let vector = world.vector;
    let signer = |address| AccountMeta::new(address, true);
    let writable = |address| AccountMeta::new(address, false);
    let instruction = |discriminator: u8, data: &[u8], accounts: Vec<AccountMeta>| {
        Instruction::new_with_bytes(PROGRAM_ID, &[&[discriminator], data].concat(), accounts)
    };
    // The second nonce account as the caller creates it, before
    // `InitializeNonce`.
    let mut created = world.accounts.clone();
    created.retain(|(key, _)| *key != one);
    created.push((one, Account::new(RENT, NonceAccount::LEN, &PROGRAM_ID)));

    let invalid = Failure(ProgramError::InvalidAccountData);
    for (instruction, accounts, expected) in [
        // Withdraw to the vector itself: moves nothing.
        (
            instruction(
                3,
                &1u64.to_le_bytes(),
                vec![signer(vector), writable(vector)],
            ),
            &world.accounts,
            Success,
        ),
        // Close to the vector itself, or a nonce account to itself: the
        // lamports would be gone, and the runtime refuses that.
        (
            instruction(4, &[], vec![signer(vector), writable(vector)]),
            &world.accounts,
            UnknownError(UnbalancedInstruction),
        ),
        (
            instruction(6, &[], vec![signer(vector), writable(zero), writable(zero)]),
            &world.accounts,
            UnknownError(UnbalancedInstruction),
        ),
        // The vector as its own nonce account.
        (
            instruction(
                6,
                &[],
                vec![signer(vector), writable(vector), writable(world.receiver)],
            ),
            &world.accounts,
            invalid.clone(),
        ),
        // InitializeNonce with one account as the nonce account and the vector.
        (
            instruction(5, &[], vec![signer(one), writable(one)]),
            &created,
            invalid.clone(),
        ),
        (
            instruction(5, &[], vec![signer(vector), writable(vector)]),
            &created,
            invalid.clone(),
        ),
        // Initialize with the vector as its own payer. Neither of the last
        // two accounts is read before the vector is found complete.
        (
            instruction(
                2,
                &[0, 0],
                vec![
                    signer(vector),
                    writable(vector),
                    AccountMeta::new_readonly(world.receiver, false),
                    AccountMeta::new_readonly(world.receiver, false),
                ],
            ),
            &world.accounts,
            Failure(ProgramError::IncorrectProgramId),
        ),
    ] {
        let (result, after) = alone(&instruction, accounts);
        assert_eq!(result, expected);
        assert_eq!(after, *accounts);
    }

    // A nonce account closed to its vector: the vector is credited.
    let close = instruction(
        6,
        &[],
        vec![signer(vector), writable(zero), writable(vector)],
    );
    let (result, after) = alone(&close, &world.accounts);
    assert_eq!(result, Success);
    assert_eq!(account(&after, &zero).lamports, 0);
    assert_eq!(account(&after, &vector).lamports, FUNDS + RENT);

    // Advance with the vector as its own nonce account: it counts as a second
    // signer, which has no `Verify`. With one, it is listed twice (see
    // `advance_refuses_a_vector_listed_twice`). The SDK refuses to build it.
    let mut advance = world.sign(Some((zero, FIRST)), &[]).instructions;
    advance[1].accounts[1] = AccountMeta::new(vector, false);
    world.refused(
        &advance,
        &world.accounts,
        1,
        ProgramError::MissingRequiredSignature,
    );

    // Advance with a nonce account listed twice, after its vector or as the
    // vector too.
    let mut twice = world.sign(Some((zero, FIRST)), &[]).instructions;
    twice[1].accounts.insert(2, AccountMeta::new(zero, false));
    world.refused(&twice, &world.accounts, 1, VectorError::ListedTwice.into());
    advance[1].accounts[0] = AccountMeta::new(zero, false);
    advance[1].accounts[1] = AccountMeta::new(zero, false);
    world.refused(
        &advance,
        &world.accounts,
        1,
        VectorError::ListedTwice.into(),
    );

    // Passthrough with one vector as two signers: it signs once, as itself.
    let mut passthrough = world.withdraw(1);
    passthrough
        .accounts
        .insert(1, passthrough.accounts[1].clone());
    passthrough.data[1] = 2;
    passthrough.data.insert(2, 0);
    let transaction = world.sign(None, &[passthrough]).instructions;
    let (result, after) = world.run(&transaction, &world.accounts);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account(&after, &world.receiver).lamports, 1_000_001);
}

#[test]
fn a_nonce_accounts_keypair_cannot_spend_it_as_a_vector() {
    let nonce = Address::new_unique();
    let thief = Address::new_unique();
    let accounts = vec![
        (nonce, nonce_account(&Address::new_unique(), NONCE)),
        (thief, Account::new(0, 0, &Address::default())),
    ];
    // The nonce account's own keypair signs a top-level Withdraw or Close.
    for data in [[&[3u8][..], &RENT.to_le_bytes()].concat(), vec![4u8]] {
        let ix = Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(nonce, true),
                AccountMeta::new(thief, false),
            ],
            data,
        };
        let result = at(5).process_instruction(&ix, &accounts);
        assert!(
            result.program_result.is_err(),
            "{:?}",
            result.program_result
        );
    }
}

#[test]
fn a_nonce_account_is_not_a_vector_of_a_nonce_account() {
    let fake = Address::new_unique();
    let new_nonce = Address::new_unique();
    // Shorter than a vector account's header.
    let accounts = vec![
        (
            new_nonce,
            Account::new(RENT, NonceAccount::LEN, &PROGRAM_ID),
        ),
        (fake, nonce_account(&Address::new_unique(), NONCE)),
    ];
    let init = create_initialize_nonce_instruction(&new_nonce, &fake);
    let result = at(5).process_instruction(&init, &accounts);
    assert!(
        result.program_result.is_err(),
        "{:?}",
        result.program_result
    );
}
