//! `Initialize`: the account is created with a key, and the verifier is
//! asked what follows it. The scheme does not matter here: the program
//! stores any key for any verifier. Ed25519's adds nothing, so its account
//! is complete in one call; `vector-mldsa44` tests the one scheme whose
//! verifier adds to the key, over several.

use ed25519_dalek::SigningKey;
use mollusk_svm::{
    program::{
        create_keyed_account_for_builtin_program, create_program_account_loader_v3,
        keyed_account_for_system_program, Builtin,
    },
    result::{types::TransactionProgramResult, ProgramResult},
    Mollusk,
};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_account_info::MAX_PERMITTED_DATA_INCREASE;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use solana_program_runtime::solana_sbpf::program::BuiltinFunctionDefinition;
use vector_signer::{
    create_initialize_nonce_instruction, create_withdraw_instruction, find_system_pda,
    find_vector_pda, VectorAccount, VectorError, ID as PROGRAM_ID,
};
use vector_testing::AnyKey;

use crate::common::{
    account_len, advance, build_vector_account, mollusk, passthrough, process_transaction, NONCE,
};
use crate::keys::{ed25519, ed25519_pubkey, ED25519, FALCON512};

const SCHEME: Address = ED25519;

/// A key: the program stores any.
const KEY: [u8; 32] = [7; 32];

/// What the payer starts with.
const FUNDS: u64 = 10_000_000_000;

/// The `Initialize` of the account of `verifier` and `key`.
fn initialize(payer: &Address, verifier: Address, key: &[u8]) -> Instruction {
    vector_signer::Account::new(AnyKey::new(verifier, key, 0))
        .initialize(payer)
        .unwrap()
        .remove(0)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Where the accounts of a [`World`] are.
const PAYER: usize = 0;
const VECTOR: usize = 1;

/// The `Initialize` of [`KEY`], not yet sent.
struct World {
    mollusk: Mollusk,
    initialize: Instruction,
    accounts: Vec<(Address, Account)>,
}

impl World {
    /// With `at_address` lamports at the address.
    fn new(at_address: u64) -> Self {
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let payer = Address::new_unique();
        let (vector, _) = find_vector_pda(&SCHEME, &KEY);
        Self {
            mollusk: mollusk(),
            initialize: initialize(&payer, SCHEME, &KEY),
            accounts: vec![
                (payer, Account::new(FUNDS, 0, &system_program)),
                (vector, Account::new(at_address, 0, &system_program)),
                (system_program, system_program_account),
                (SCHEME, create_program_account_loader_v3(&SCHEME)),
                (FALCON512, create_program_account_loader_v3(&FALCON512)),
            ],
        }
    }

    /// Run one `Initialize`. One that fails leaves every account as it was.
    fn send(&mut self, initialize: &Instruction) -> ProgramResult {
        let result = self.mollusk.process_instruction(initialize, &self.accounts);
        if result.program_result.is_err() {
            assert_eq!(result.resulting_accounts, self.accounts);
        }
        println!("initialize: {} CUs", result.compute_units_consumed);
        self.accounts = result.resulting_accounts;
        result.program_result
    }

    fn refuses(&mut self, change: impl FnOnce(&mut Instruction), error: ProgramError) {
        let mut initialize = self.initialize.clone();
        change(&mut initialize);
        assert_eq!(self.send(&initialize), ProgramResult::Failure(error));
    }
}

/// A scheme whose verifier adds nothing to the key takes one call: the
/// account holds the key, the rent of its length, and the header of a
/// vector account, its first nonce derived from the latest slot hash.
#[test]
fn a_key_its_verifier_adds_nothing_to_is_complete_in_one_call() {
    let seed = sha256(&[SCHEME.as_ref(), &KEY].concat());
    // Nothing at the address, too little, and more than the rent.
    for at_address in [0, 1, 1_000_000_000] {
        let mut world = World::new(at_address);
        world.mollusk.warp_to_slot(3);
        let initialize = world.initialize.clone();
        assert_eq!(world.send(&initialize), ProgramResult::Success);

        let (vector, account) = &world.accounts[VECTOR];
        let (_, bump) = find_vector_pda(&SCHEME, &KEY);
        let (_, system_bump) = find_system_pda(vector);
        let rent = world
            .mollusk
            .sysvars
            .rent
            .minimum_balance(account_len(&KEY));
        let (hash_slot, hash) = world.mollusk.sysvars.slot_hashes.first().unwrap();
        let latest = [&hash_slot.to_le_bytes()[..], hash.as_ref()].concat();
        let expected = [
            &sha256(&[&seed[..], &latest].concat())[..],
            &seed,
            SCHEME.as_ref(),
            &3u64.to_le_bytes(),
            // The key's length, then `state_len`: 0, Ed25519 keys never
            // change.
            &[bump, system_bump, KEY.len() as u8, 0, 0, 0, 0, 0],
            &KEY,
        ]
        .concat();
        assert_eq!(account.owner, PROGRAM_ID);
        assert_eq!(account.data, expected);
        assert_eq!(account.lamports, rent.max(at_address));
        assert_eq!(
            world.accounts[PAYER].1.lamports,
            FUNDS - (rent - at_address.min(rent))
        );
    }
}

/// The account is created only at the address of this verifier and key.
#[test]
fn initialize_refuses_a_vector_that_is_not_the_address_of_the_verifier_and_the_key() {
    let mut world = World::new(0);
    world.refuses(
        |initialize| initialize.accounts[3].pubkey = FALCON512,
        ProgramError::InvalidSeeds,
    );
    world.refuses(
        |initialize| initialize.data[3] ^= 1,
        ProgramError::InvalidSeeds,
    );
    world.refuses(
        |initialize| initialize.data.push(0),
        ProgramError::InvalidSeeds,
    );
    world.refuses(
        |initialize| initialize.data.truncate(3),
        ProgramError::InvalidSeeds,
    );
    // No verifier is no address either.
    world.refuses(
        |initialize| initialize.accounts[3].pubkey = Address::default(),
        ProgramError::IncorrectProgramId,
    );
    // Another address, with nothing at it.
    world.accounts[VECTOR].0 = Address::new_unique();
    let elsewhere = world.accounts[VECTOR].0;
    world.refuses(
        |initialize| initialize.accounts[1].pubkey = elsewhere,
        ProgramError::InvalidSeeds,
    );
}

/// Four accounts: there is no fifth to read anything from.
#[test]
fn initialize_refuses_any_other_number_of_accounts() {
    let mut world = World::new(0);
    world.refuses(
        |initialize| initialize.accounts.truncate(3),
        ProgramError::NotEnoughAccountKeys,
    );
    world.refuses(
        |initialize| {
            let extra = AccountMeta::new_readonly(FALCON512, false);
            initialize.accounts.push(extra)
        },
        ProgramError::NotEnoughAccountKeys,
    );
}

/// The call moves the payer's lamports, so the payer signs it.
#[test]
fn initialize_refuses_a_payer_that_does_not_sign() {
    let mut world = World::new(0);
    let mut unsigned = world.initialize.clone();
    unsigned.accounts[0].is_signer = false;
    assert!(world.send(&unsigned).is_err());
}

/// A complete account takes no more. Its own key again, or a later call's
/// nothing, leaves it as it is, so a registration someone else finished
/// still lands. Its key is not compared, as an update may have changed its
/// start: another key changes nothing either. Another `state_len` is
/// refused.
#[test]
fn initialize_leaves_a_complete_account_as_it_is() {
    let mut world = World::new(0);
    let initialize = world.initialize.clone();
    assert_eq!(world.send(&initialize), ProgramResult::Success);
    let complete = world.accounts.clone();
    for change in [
        |_: &mut Instruction| (),
        |i: &mut Instruction| i.data.truncate(3),
        |i: &mut Instruction| *i.data.last_mut().unwrap() ^= 1,
    ] {
        let mut again = world.initialize.clone();
        change(&mut again);
        assert_eq!(world.send(&again), ProgramResult::Success);
        assert_eq!(world.accounts, complete);
    }
    world.refuses(
        |initialize| initialize.data[1] ^= 1,
        ProgramError::InvalidInstructionData,
    );
}

/// The verifier's `Expand` refuses an account whose `state_len` is not its
/// scheme's: whoever sends the first `Initialize` cannot make a key that never
/// changes take updates, or one that must change keep still.
#[test]
fn initialize_refuses_a_state_len_the_verifier_does_not_take() {
    let mut world = World::new(0);
    world.refuses(
        |initialize| initialize.data[1] ^= 1,
        ProgramError::InvalidAccountData,
    );

    // Also for a key so long that no whole answer of `Expand` fits after it
    // in the call that creates the account: it is asked all the same, and
    // with nothing to add the account is complete in that one call.
    let long = [7; 9_500];
    world.initialize = initialize(&world.accounts[PAYER].0, SCHEME, &long);
    world.accounts[VECTOR].0 = find_vector_pda(&SCHEME, &long).0;
    world.refuses(
        |initialize| initialize.data[1] ^= 1,
        ProgramError::InvalidAccountData,
    );
    let initialize = world.initialize.clone();
    assert_eq!(world.send(&initialize), ProgramResult::Success);
    assert!(VectorAccount::load(&world.accounts[VECTOR].1.data).is_ok());
}

/// The call that creates the account grows it at most
/// `MAX_PERMITTED_DATA_INCREASE` bytes, header included: a longer key could
/// never be created, and is refused before anything is.
#[test]
fn initialize_refuses_a_key_the_creating_call_cannot_hold() {
    let longest = MAX_PERMITTED_DATA_INCREASE - VectorAccount::HEADER_LEN;
    for (len, expected) in [
        (longest, ProgramResult::Success),
        (
            longest + 1,
            ProgramResult::Failure(ProgramError::InvalidInstructionData),
        ),
    ] {
        let mut world = World::new(0);
        let key = vec![7; len];
        world.initialize = initialize(&world.accounts[PAYER].0, SCHEME, &key);
        world.accounts[VECTOR].0 = find_vector_pda(&SCHEME, &key).0;
        let initialize = world.initialize.clone();
        assert_eq!(world.send(&initialize), expected);
    }
}

/// Anyone can assign an account of zeros to the program, or own a nonce
/// account. Neither waits for the rest of an identity: the first names the
/// zero address as its verifier, which `Initialize` takes from no one.
#[test]
fn initialize_refuses_an_account_it_did_not_create() {
    let zeroed = |len| Account::new(1_000_000_000, len, &PROGRAM_ID);
    let mut nonce_account = zeroed(72);
    nonce_account.data.fill(0x11);
    for (account, error) in [
        (
            zeroed(VectorAccount::HEADER_LEN),
            ProgramError::IncorrectProgramId,
        ),
        (zeroed(10_240), ProgramError::IncorrectProgramId),
        // Too short for a header.
        (zeroed(1), ProgramError::InvalidAccountData),
        (nonce_account, ProgramError::InvalidAccountData),
    ] {
        let mut world = World::new(0);
        world.accounts[VECTOR].1 = account;
        world.refuses(|_| (), error.clone());
        world.refuses(|initialize| initialize.data.truncate(3), error);
    }
}

/// A made-up verifier, run by the test: its `Expand` returns 32 bytes once,
/// which it says the program named by the account's key set.
const FORGER: Address = Address::new_from_array([0xf0; 32]);

solana_program_runtime::declare_process_instruction!(Forger, 1, |invoke_context| {
    let instruction = invoke_context
        .transaction_context
        .get_current_instruction_context()?;
    let key = {
        let vector = instruction.try_borrow_instruction_account(0)?;
        vector.get_data()[VectorAccount::HEADER_LEN..].to_vec()
    };
    if let Ok(setter) = <[u8; 32]>::try_from(key) {
        invoke_context
            .transaction_context
            .set_return_data(setter.into(), vec![0xaa; 32])?;
    }
    Ok(())
});

/// What a verifier returns is appended only if the verifier itself set it.
/// Return data is the last program's to set it, so a verifier that calls
/// another program and sets none hands back that program's.
///
/// The same verifier and the same 32 bytes twice: set under its own name,
/// they are appended; under another's, the call is refused.
#[test]
fn initialize_refuses_return_data_its_verifier_did_not_set() {
    for (setter, expected) in [
        (FORGER, ProgramResult::Success),
        (
            FALCON512,
            ProgramResult::Failure(ProgramError::IncorrectProgramId),
        ),
    ] {
        let mut world = World::new(0);
        world.mollusk.program_cache.add_builtin(Builtin {
            program_id: FORGER,
            name: "forger",
            register_fn: Forger::register,
        });
        let key = setter.to_bytes();
        world.initialize = initialize(&world.accounts[PAYER].0, FORGER, &key);
        world.accounts[VECTOR].0 = world.initialize.accounts[1].pubkey;
        world.accounts[3] = create_keyed_account_for_builtin_program(&FORGER, "forger");
        let initialize = world.initialize.clone();
        assert_eq!(world.send(&initialize), expected);
        if expected.is_ok() {
            let stored = [&key[..], &[0xaa; 32]].concat();
            let account = &world.accounts[VECTOR].1;
            assert_eq!(account.data[VectorAccount::HEADER_LEN..], stored);
            assert_ne!(account.data[..32], [0; 32]);
        }
    }
}

/// A made-up verifier, run by the test, that answers every `Expand` with
/// the same 32 bytes.
const REPEATER: Address = Address::new_from_array([0xf1; 32]);

solana_program_runtime::declare_process_instruction!(Repeater, 1, |invoke_context| {
    invoke_context
        .transaction_context
        .set_return_data(REPEATER, vec![0xbb; 32])?;
    Ok(())
});

/// Every answer of `Expand` but the last is `EXPAND_LEN` bytes, so a shorter
/// one is the last: the identity ends there, and the verifier is not asked
/// again.
#[test]
fn a_short_answer_ends_the_identity() {
    let mut world = World::new(0);
    world.mollusk.program_cache.add_builtin(Builtin {
        program_id: REPEATER,
        name: "repeater",
        register_fn: Repeater::register,
    });
    world.initialize = initialize(&world.accounts[PAYER].0, REPEATER, &KEY);
    world.accounts[VECTOR].0 = world.initialize.accounts[1].pubkey;
    world.accounts[3] = create_keyed_account_for_builtin_program(&REPEATER, "repeater");
    let initialize = world.initialize.clone();
    assert_eq!(world.send(&initialize), ProgramResult::Success);
    let account = &world.accounts[VECTOR].1;
    assert_eq!(
        account.data[VectorAccount::HEADER_LEN..],
        [&KEY[..], &[0xbb; 32]].concat()
    );
    assert!(VectorAccount::load(&account.data).is_ok());
}

/// An account whose identity is still being written has no nonce, so it is
/// not a vector account: nothing acts for it. Here it already holds a whole
/// Ed25519 key, and a signature of that key its verifier accepts.
/// `vector-mldsa44` has the same of an account the program left
/// unfinished.
#[test]
fn an_unfinished_account_acts_for_no_one() {
    let mollusk = mollusk();
    let key = SigningKey::from_bytes(&[5; 32]);
    let identity = ed25519_pubkey(&key);
    let mut signer = ed25519(&key);
    let vector = signer.account.address();
    let mut account = build_vector_account(NONCE, &ED25519, &identity, 1_000_000_000, &identity);
    account.data[..32].fill(0);
    let receiver = Address::new_unique();
    let accounts = [(vector, account), (receiver, Account::default())];

    // The client signs at no zero nonce, so this is signed at another. The
    // `Advance` reads the account before it makes the digest.
    let withdraw = create_withdraw_instruction(&vector, &receiver, 1);
    let passthrough = passthrough(&mut [signer.at(NONCE)], &[withdraw]);
    let transaction =
        advance(&mut [signer.at(NONCE)], std::slice::from_ref(&passthrough)).instructions;

    // `Advance`: its `Verify` passes, and it is the one that refuses.
    let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(1, ProgramError::InvalidAccountData)
    );
    assert_eq!(result.resulting_accounts, accounts);

    // `Passthrough` acts only for an account an `Advance` listed, and none
    // can list this one.
    let result = process_transaction(&mollusk, [&passthrough], &accounts, &[]);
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
}
