//! `Initialize` of an identity too long for a transaction: it is the data
//! of a source account, and the vector account grows towards it over as
//! many calls as the runtime's limit on growth takes, each checked against
//! the address.
//!
//! The scheme does not matter here: the program stores any identity for any
//! verifier. `tests/mldsa44.rs` runs the one scheme that needs it.

use ed25519_dalek::SigningKey;
use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, ProgramResult},
    Mollusk,
};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use vector_core::{
    create_initialize_from_instructions, create_initialize_instruction,
    create_initialize_nonce_instruction, create_passthrough_instruction,
    create_withdraw_subinstruction, ed25519_pubkey, find_system_pda, find_vector_pda,
    sign_advance_instructions_ed25519, vector_seed, PassthroughSigner, VectorAccount, VectorError,
    ED25519, FALCON512, PROGRAM_ID,
};

use crate::common::{account_len, build_vector_account, mollusk, process_transaction, NONCE};

const SCHEME: Address = ED25519;

/// The most an account grows in one instruction.
const GROWTH: usize = 10_240;

/// What each payer starts with.
const FUNDS: u64 = 10_000_000_000;

/// A made-up identity of `len` bytes.
fn identity(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ (i >> 8) as u8).collect()
}

/// An identity whose account takes three calls, the last one short.
fn long() -> Vec<u8> {
    identity(2 * GROWTH + 100)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The account of an identity as its `Initialize` calls land, one by one.
struct Upload {
    mollusk: Mollusk,
    payers: [Address; 2],
    vector: Address,
    source: Address,
    /// The calls that write the identity: the same one, as many times as
    /// the account takes to grow.
    calls: Vec<Instruction>,
    accounts: Vec<(Address, Account)>,
}

/// Where the accounts of an [`Upload`] are.
const VECTOR: usize = 2;
const SOURCE: usize = 4;

impl Upload {
    /// Nothing written yet, with `at_address` lamports at the address. The
    /// source is an account of a program that does not exist.
    fn new(identity: &[u8], at_address: u64) -> Self {
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let payers = [Address::new_unique(), Address::new_unique()];
        let source = Address::new_unique();
        let (vector, _) = find_vector_pda(&SCHEME, identity);
        let mut source_account = Account::new(1, identity.len(), &Address::new_unique());
        source_account.data.copy_from_slice(identity);
        Self {
            mollusk: mollusk(),
            payers,
            vector,
            source,
            calls: create_initialize_from_instructions(&payers[0], &SCHEME, identity, &source),
            accounts: vec![
                (payers[0], Account::new(FUNDS, 0, &system_program)),
                (payers[1], Account::new(FUNDS, 0, &system_program)),
                (vector, Account::new(at_address, 0, &system_program)),
                (system_program, system_program_account),
                (source, source_account),
                (SCHEME, Account::default()),
                (FALCON512, Account::default()),
            ],
        }
    }

    /// With the first `landed` calls of `identity` landed.
    fn after(identity: &[u8], landed: usize) -> Self {
        let mut upload = Self::new(identity, 0);
        for call in upload.calls.clone().iter().take(landed) {
            assert_eq!(upload.send(call), ProgramResult::Success);
        }
        upload
    }

    /// Run one `Initialize`. One that fails leaves every account as it was.
    fn send(&mut self, initialize: &Instruction) -> ProgramResult {
        let result = self.mollusk.process_instruction(initialize, &self.accounts);
        if result.program_result.is_err() {
            assert_eq!(result.resulting_accounts, self.accounts);
        }
        self.accounts = result.resulting_accounts;
        result.program_result
    }

    fn refuses(&mut self, initialize: &Instruction, error: ProgramError) {
        assert_eq!(self.send(initialize), ProgramResult::Failure(error));
    }

    /// [`refuses`](Self::refuses), with `data` as what the source holds.
    fn refuses_source(&mut self, data: Vec<u8>, error: ProgramError) {
        let call = self.calls[0].clone();
        let held = std::mem::replace(&mut self.accounts[SOURCE].1.data, data);
        self.refuses(&call, error);
        self.accounts[SOURCE].1.data = held;
    }

    fn account(&self) -> &Account {
        &self.accounts[VECTOR].1
    }

    /// Whether the account names a verifier yet.
    fn is_complete(&self) -> bool {
        self.account().data[64..96] != [0; 32]
    }
}

/// Each call grows the account by as much as the runtime allows and copies
/// that much of the source. The first pays the rent of the whole account.
/// It names no verifier until the last, when the header is that of any
/// vector account: the first nonce and the creation slot are those of the
/// call that completes it.
#[test]
fn a_long_identity_is_copied_from_a_source_and_is_complete_only_after_the_last_call() {
    let identity = long();
    let seed = vector_seed(&SCHEME, &identity);
    let (_, bump) = find_vector_pda(&SCHEME, &identity);
    // Nothing at the address, too little, and more than the whole rent.
    for at_address in [0, 1, 1_000_000_000] {
        let mut upload = Upload::new(&identity, at_address);
        let calls = upload.calls.clone();
        assert_eq!(calls.len(), 3);
        let (_, system_bump) = find_system_pda(&upload.vector);
        let rent = upload
            .mollusk
            .sysvars
            .rent
            .minimum_balance(account_len(&identity));

        for (i, call) in calls.iter().enumerate() {
            upload.mollusk.warp_to_slot(3 + i as u64);
            assert_eq!(upload.send(call), ProgramResult::Success);

            let account = upload.account();
            let len = account_len(&identity).min((i + 1) * GROWTH);
            assert_eq!(account.owner, PROGRAM_ID);
            assert_eq!(account.data.len(), len);
            assert_eq!(account.lamports, rent.max(at_address));
            if i + 1 < calls.len() {
                // Not a vector account yet: no nonce, verifier or slot.
                let unfinished = [
                    &[0; 32][..],
                    &seed,
                    &[0; 32],
                    &[0; 8],
                    &[bump, system_bump, 0, 0, 0, 0, 0, 0],
                    &identity[..len - VectorAccount::HEADER_LEN],
                ]
                .concat();
                assert_eq!(account.data, unfinished);
                assert!(!upload.is_complete());
            }
        }
        assert_eq!(
            upload.accounts[0].1.lamports,
            FUNDS - (rent - at_address.min(rent))
        );
        assert_eq!(upload.accounts[1].1.lamports, FUNDS);

        let slot = 3 + calls.len() as u64 - 1;
        let (hash_slot, hash) = upload.mollusk.sysvars.slot_hashes.first().unwrap();
        let latest = [&hash_slot.to_le_bytes()[..], hash.as_ref()].concat();
        let expected = [
            &sha256(&[&seed[..], &latest].concat())[..],
            &seed,
            SCHEME.as_ref(),
            &slot.to_le_bytes(),
            &[bump, system_bump, 0, 0, 0, 0, 0, 0],
            &identity,
        ]
        .concat();
        assert_eq!(upload.account().data, expected);
    }
}

/// An account of exactly the growth limit is one call, and one byte more is
/// two.
#[test]
fn an_account_takes_one_call_for_every_10240_bytes() {
    let header = VectorAccount::HEADER_LEN;
    for (len, calls) in [
        (0, 1),
        (GROWTH - header, 1),
        (GROWTH - header + 1, 2),
        (2 * GROWTH - header, 2),
        (2 * GROWTH - header + 1, 3),
    ] {
        let identity = identity(len);
        let upload = Upload::after(&identity, usize::MAX);
        assert_eq!(upload.calls.len(), calls);
        assert!(upload.is_complete());
        assert_eq!(upload.account().data[header..], identity);

        // One call fewer leaves it unfinished.
        if calls > 1 {
            assert!(!Upload::after(&identity, calls - 1).is_complete());
        }
    }
}

/// Every call checks the source against the seed the account was created
/// with, so no one can finish it with anything but the identity its address
/// commits to.
#[test]
fn initialize_refuses_a_later_source_that_holds_anything_else() {
    let identity = long();
    for landed in [1, 2] {
        let mut upload = Upload::after(&identity, landed);

        // One bit: of what is stored already, and of what is still to come.
        for at in [0, GROWTH, identity.len() - 1] {
            let mut flipped = identity.clone();
            flipped[at] ^= 1;
            upload.refuses_source(flipped, ProgramError::InvalidSeeds);
        }
        // Another length: shorter, longer, only what is stored, nothing.
        let stored = upload.account().data.len() - VectorAccount::HEADER_LEN;
        for len in [identity.len() - 1, identity.len() + 1, stored, 0] {
            let mut resized = identity.clone();
            resized.resize(len, 0);
            upload.refuses_source(resized, ProgramError::InvalidSeeds);
        }
        // The same source, under another verifier.
        let mut other_verifier = upload.calls[0].clone();
        other_verifier.accounts[3].pubkey = FALCON512;
        upload.refuses(&other_verifier, ProgramError::InvalidSeeds);
        // And under none.
        let mut no_verifier = upload.calls[0].clone();
        no_verifier.accounts[3].pubkey = Address::default();
        upload.refuses(&no_verifier, ProgramError::IncorrectProgramId);
        // No source: an identity in the data, of some other key.
        let mut in_data = create_initialize_instruction(&upload.payers[0], &SCHEME, &[7; 32]);
        in_data.accounts[1].pubkey = upload.vector;
        upload.refuses(&in_data, ProgramError::InvalidSeeds);

        // It still takes the identity.
        let call = upload.calls[0].clone();
        assert_eq!(upload.send(&call), ProgramResult::Success);
    }
}

/// The first call creates the account only at the address of this verifier
/// and of what the source holds.
#[test]
fn initialize_refuses_a_vector_that_is_not_the_address_of_the_verifier_and_the_source() {
    let identity = long();
    let mut upload = Upload::new(&identity, 0);

    let mut flipped = identity.clone();
    flipped[identity.len() - 1] ^= 1;
    upload.refuses_source(flipped, ProgramError::InvalidSeeds);
    upload.refuses_source(identity[..GROWTH].to_vec(), ProgramError::InvalidSeeds);

    let mut other_verifier = upload.calls[0].clone();
    other_verifier.accounts[3].pubkey = FALCON512;
    upload.refuses(&other_verifier, ProgramError::InvalidSeeds);

    // Another address, with nothing at it.
    upload.accounts[VECTOR].0 = Address::new_unique();
    let mut elsewhere = upload.calls[0].clone();
    elsewhere.accounts[1].pubkey = upload.accounts[VECTOR].0;
    upload.refuses(&elsewhere, ProgramError::InvalidSeeds);
}

/// One identity: the source's, or the one in the data. And one source.
#[test]
fn initialize_refuses_a_source_and_an_identity_together() {
    let identity = long();
    for landed in [0, 1] {
        let mut upload = Upload::after(&identity, landed);
        let call = upload.calls[0].clone();

        for extra in [&[0][..], &identity[..32], &identity] {
            let mut both = call.clone();
            both.data.extend_from_slice(extra);
            upload.refuses(&both, ProgramError::InvalidInstructionData);
        }

        let mut five = call.clone();
        five.accounts
            .push(AccountMeta::new_readonly(upload.source, false));
        upload.refuses(&five, ProgramError::NotEnoughAccountKeys);

        let mut two = call.clone();
        two.accounts.truncate(2);
        upload.refuses(&two, ProgramError::NotEnoughAccountKeys);
    }
}

/// Nothing is asked of the source but its bytes: the address commits to
/// them. Whoever owns it, the account that results is the same.
#[test]
fn the_source_may_be_an_account_of_any_owner() {
    let identity = long();
    let built = Upload::after(&identity, usize::MAX);
    let (system_program, _) = keyed_account_for_system_program();
    for owner in [system_program, PROGRAM_ID, FALCON512] {
        let mut upload = Upload::new(&identity, 0);
        upload.accounts[SOURCE].1.owner = owner;
        for call in upload.calls.clone() {
            assert_eq!(upload.send(&call), ProgramResult::Success);
        }
        assert_eq!(upload.account(), built.account());
    }
}

/// The vector account or the payer named as the source too: the program
/// would read an account while it changes it.
#[test]
fn initialize_refuses_the_vector_or_the_payer_as_its_own_source() {
    // The account of no identity at all is the one address an empty
    // account could name itself the source of.
    for landed in [0, 1] {
        let mut upload = Upload::after(&[], 0);
        if landed == 1 {
            upload = Upload::after(&long(), 1);
        }
        for own in [upload.vector, upload.payers[0]] {
            let mut call = upload.calls[0].clone();
            call.accounts[3].pubkey = own;
            assert!(upload.send(&call).is_err());
        }
    }
}

/// The first call moves the payer's lamports, so the payer signs it.
#[test]
fn initialize_refuses_a_payer_that_does_not_sign() {
    let mut upload = Upload::new(&long(), 0);
    let mut unsigned = upload.calls[0].clone();
    unsigned.accounts[0].is_signer = false;
    assert!(upload.send(&unsigned).is_err());
}

/// Anyone can make the later calls: they can only write the identity, and
/// they move no lamports.
#[test]
fn anyone_can_make_the_later_calls() {
    let identity = long();
    let by_one = Upload::after(&identity, usize::MAX);

    let mut by_two = Upload::after(&identity, 1);
    for call in by_two.calls.clone().iter().skip(1) {
        let mut call = call.clone();
        call.accounts[0] = AccountMeta::new_readonly(by_two.payers[1], false);
        assert_eq!(by_two.send(&call), ProgramResult::Success);
    }
    assert_eq!(by_one.account(), by_two.account());
    assert_eq!(by_two.accounts[1].1.lamports, FUNDS);
}

/// A complete account takes no more of any identity: not its own again,
/// from a source or from the data.
#[test]
fn initialize_refuses_a_complete_account() {
    let identity = long();
    let mut upload = Upload::after(&identity, usize::MAX);
    let call = upload.calls[0].clone();
    upload.refuses(&call, ProgramError::AccountAlreadyInitialized);
    upload.refuses_source(vec![7; 32], ProgramError::AccountAlreadyInitialized);

    let mut in_data = create_initialize_instruction(&upload.payers[0], &SCHEME, &identity);
    upload.refuses(&in_data, ProgramError::AccountAlreadyInitialized);
    in_data = create_initialize_instruction(&upload.payers[0], &SCHEME, &[7; 32]);
    in_data.accounts[1].pubkey = upload.vector;
    upload.refuses(&in_data, ProgramError::AccountAlreadyInitialized);

    // One whose identity came in the data refuses a source the same.
    let key = [7; 32];
    let mut small = Upload::new(&key, 0);
    let in_data = create_initialize_instruction(&small.payers[0], &SCHEME, &key);
    assert_eq!(small.send(&in_data), ProgramResult::Success);
    assert!(small.is_complete());
    let call = small.calls[0].clone();
    small.refuses(&call, ProgramError::AccountAlreadyInitialized);
}

/// Anyone can assign an account of zeros to the program, or own a nonce
/// account. Neither waits for the rest of an identity.
#[test]
fn initialize_refuses_an_account_it_did_not_create() {
    let zeroed = |len| Account::new(1_000_000_000, len, &PROGRAM_ID);
    let mut nonce_account = zeroed(72);
    nonce_account.data.fill(0x11);
    for (account, error) in [
        // Zeros where the seed would be.
        (
            zeroed(VectorAccount::HEADER_LEN),
            ProgramError::InvalidSeeds,
        ),
        (zeroed(GROWTH), ProgramError::InvalidSeeds),
        (zeroed(2 * GROWTH), ProgramError::InvalidSeeds),
        // Too short for a header.
        (zeroed(1), ProgramError::InvalidAccountData),
        (nonce_account, ProgramError::InvalidAccountData),
    ] {
        let mut upload = Upload::new(&long(), 0);
        upload.accounts[VECTOR].1 = account;
        let call = upload.calls[0].clone();
        upload.refuses(&call, error);
    }
}

/// An account whose identity is still being written names no verifier, so
/// it is not a vector account: nothing acts for it. Here it already holds a
/// whole Ed25519 key, and a signature of that key its verifier accepts.
#[test]
fn an_unfinished_account_acts_for_no_one() {
    let mollusk = mollusk();
    let key = SigningKey::from_bytes(&[5; 32]);
    let identity = ed25519_pubkey(&key);
    let (vector, _) = find_vector_pda(&ED25519, &identity);
    let mut account = build_vector_account(NONCE, &ED25519, &identity, 1_000_000_000, &identity);
    account.data[64..96].fill(0);
    let receiver = Address::new_unique();
    let accounts = [(vector, account), (receiver, Account::default())];

    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&ED25519, &identity)],
        &[create_withdraw_subinstruction(
            &ED25519, &identity, &receiver, 1,
        )],
    );
    let advance = sign_advance_instructions_ed25519(
        &key,
        &NONCE,
        &[],
        std::slice::from_ref(&passthrough),
        None,
        None,
    );

    // `Advance`: its `Verify` passes, and it is the one that refuses.
    let result = process_transaction(
        &mollusk,
        &[&advance[0], &advance[1], &passthrough],
        &accounts,
        &[],
    );
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::InvalidAccountData)
    );
    assert_eq!(result.resulting_accounts, accounts);

    // `Passthrough` acts only for an account an `Advance` listed, and none
    // can list this one.
    let result = process_transaction(&mollusk, &[&passthrough], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, VectorError::NotAdvanced.into())
    );
    assert_eq!(result.resulting_accounts, accounts);

    // `InitializeNonce`.
    let nonce = Address::new_unique();
    let nonce_account = Account::new(1_000_000_000, 72, &PROGRAM_ID);
    let with_nonce = [accounts[0].clone(), (nonce, nonce_account)];
    let result = mollusk.process_instruction(
        &create_initialize_nonce_instruction(&nonce, &vector),
        &with_nonce,
    );
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::InvalidAccountData)
    );
    assert_eq!(result.resulting_accounts, with_nonce);

    // And the same of one the program itself left unfinished.
    for landed in [1, 2] {
        let upload = Upload::after(&long(), landed);
        let unfinished = [
            (upload.vector, upload.account().clone()),
            (nonce, Account::new(1_000_000_000, 72, &PROGRAM_ID)),
        ];
        let result = mollusk.process_instruction(
            &create_initialize_nonce_instruction(&nonce, &upload.vector),
            &unfinished,
        );
        assert_eq!(
            result.program_result,
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
}
