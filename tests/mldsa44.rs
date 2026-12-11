//! ML-DSA-44 tests.
//!
//! The identity is the 1,312-byte public key prepared: 20,544 bytes. One
//! transaction registers a key: the verifier prepares it into a scratch
//! account, and `Initialize` copies it from there. Every `Verify` reads it
//! in the account.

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
use solana_program_error::ProgramError;
use vector_core::{
    advance_message, advance_vector_digest, create_advance_instructions, create_initialize_mldsa44,
    create_initialize_nonce_instruction, create_passthrough_instruction,
    create_withdraw_subinstruction, ed25519_pubkey, find_vector_pda, mldsa44_identity,
    signer_digest, verify_advance, AdvanceEntry, AdvanceSigner, PassthroughSigner, SignerNonce,
    VectorAccount, VerifyError, ED25519, MLDSA44, MLDSA44_IDENTITY_LEN, MLDSA44_PUBLIC_KEY_LEN,
    MLDSA44_VERIFIER,
};

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mollusk, process_transaction,
    run_round_trip_spl, NONCE,
};

type PublicKey = [u8; MLDSA44_PUBLIC_KEY_LEN];
type Signature = [u8; ml_dsa_44::SIG_LEN];
type Accounts = Vec<(Address, Account)>;

fn keypair() -> (PublicKey, ml_dsa_44::PrivateKey) {
    let (pk, sk) = ml_dsa_44::try_keygen().unwrap();
    (pk.into_bytes(), sk)
}

fn sign(digest: &[u8; 32], sk: &ml_dsa_44::PrivateKey) -> Signature {
    sk.try_sign(&vector_core::signed(digest), &[]).unwrap()
}

/// The offline check, of the identity as the account stores it.
fn verify_offline(
    identity: &[u8],
    nonce: &[u8; 32],
    signature: &[u8],
) -> Result<[u8; 32], VerifyError> {
    let entry = AdvanceEntry::new(
        AdvanceSigner::new(&MLDSA44, identity),
        SignerNonce::Vector(*nonce),
        signature,
    );
    verify_advance(None, &[entry], &[], &[], None, None).map(|digests| digests[0])
}

/// What registration has to fit: the most compute one transaction gets.
const TRANSACTION_CU_LIMIT: u64 = 1_400_000;

/// What the payer of a registration starts with.
const FUNDS: u64 = 10_000_000_000;

/// The registration of a new key, not yet sent: its one transaction, and
/// the accounts as they are before it.
struct Registration {
    mollusk: Mollusk,
    sk: ml_dsa_44::PrivateKey,
    identity: Vec<u8>,
    payer: Address,
    scratch: Address,
    vector: Address,
    /// System `CreateAccount`, `Prepare`, three `Initialize`, `Close`.
    instructions: Vec<Instruction>,
    accounts: Vec<(Address, Account)>,
}

impl Registration {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = TRANSACTION_CU_LIMIT;
        let (pk, sk) = keypair();
        let identity = mldsa44_identity(&pk);
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let payer = Address::new_unique();
        let scratch = Address::new_unique();
        let (vector, _) = find_vector_pda(&MLDSA44, &identity);
        let lamports = mollusk.sysvars.rent.minimum_balance(MLDSA44_IDENTITY_LEN);
        Self {
            instructions: create_initialize_mldsa44(&payer, &scratch, lamports, &pk),
            accounts: vec![
                (payer, Account::new(FUNDS, 0, &system_program)),
                (scratch, Account::default()),
                (vector, Account::default()),
                (system_program, system_program_account),
            ],
            mollusk,
            sk,
            identity,
            payer,
            scratch,
            vector,
        }
    }

    /// The rent of the vector account: all a registration costs.
    fn rent(&self) -> u64 {
        let len = account_len(&self.identity);
        self.mollusk.sysvars.rent.minimum_balance(len)
    }

    fn account(&self, address: &Address) -> &Account {
        let found = self.accounts.iter().find(|(key, _)| key == address);
        &found.unwrap().1
    }

    /// Run the next `count` instructions one by one, and return what each
    /// consumed.
    fn step(&mut self, count: usize) -> Vec<u64> {
        let instructions: Vec<_> = self.instructions.drain(..count).collect();
        let mut consumed = Vec::new();
        for instruction in &instructions {
            let result = self
                .mollusk
                .process_instruction(instruction, &self.accounts);
            assert_eq!(result.program_result, ProgramResult::Success);
            consumed.push(result.compute_units_consumed);
            self.accounts = result.resulting_accounts;
        }
        consumed
    }

    /// An advance of the account as it is, signed by its key.
    fn advance(&self) -> TransactionResult {
        let account = self.account(&self.vector).clone();
        let nonce: [u8; 32] = account.data[..32].try_into().unwrap();
        let (message, digest) = advance_vector_digest(
            None,
            &AdvanceSigner::new(&MLDSA44, &self.identity),
            &nonce,
            &[],
            &[],
            None,
        );
        let signature = sign(&digest, &self.sk);
        let advance = create_advance_instructions(
            None,
            &message,
            &[(AdvanceSigner::new(&MLDSA44, &self.identity), &signature)],
        );
        process_transaction(
            &self.mollusk,
            &advance.iter().collect::<Vec<_>>(),
            &[(self.vector, account)],
            &[],
        )
    }
}

/// One transaction registers a key: the verifier prepares it into a scratch
/// account, three `Initialize` copy it into the account of the key, and the
/// scratch account's lamports come back. The payer is out the rent of the
/// one account that stays. An advance the key signed then verifies.
#[test]
fn register_in_one_transaction_then_advance() {
    let mut registration = Registration::new();
    assert_eq!(registration.instructions.len(), 6);

    let result = process_transaction(
        &registration.mollusk,
        &registration.instructions.iter().collect::<Vec<_>>(),
        &registration.accounts,
        &[Check::success()],
    );
    assert!(result.compute_units_consumed < TRANSACTION_CU_LIMIT);
    println!(
        "mldsa44 initialize: {} CUs in one transaction",
        result.compute_units_consumed
    );
    registration.accounts = result.resulting_accounts;

    let registered = registration.account(&registration.vector);
    assert_eq!(registered.owner, vector_core::PROGRAM_ID);
    assert_eq!(registered.lamports, registration.rent());
    assert_eq!(registered.data[64..96], *MLDSA44_VERIFIER.as_ref());
    assert_eq!(
        registered.data[VectorAccount::HEADER_LEN..],
        registration.identity
    );
    assert_eq!(registration.account(&registration.scratch).lamports, 0);
    assert_eq!(
        registration.account(&registration.payer).lamports,
        FUNDS - registration.rent()
    );

    let advanced = registration.advance();
    assert_eq!(advanced.program_result, TransactionProgramResult::Success);
    println!("mldsa44 advance: {} CUs", advanced.compute_units_consumed);
}

/// The same six instructions one by one. `Prepare` leaves the prepared key
/// in the scratch account. The first `Initialize` pays the whole rent; the
/// account names no verifier, and nothing acts for it, until the third. A
/// fourth is refused.
#[test]
fn an_account_is_unfinished_until_the_last_initialize() {
    let mut registration = Registration::new();
    let (vector, scratch) = (registration.vector, registration.scratch);
    let mut consumed = registration.step(2);
    assert_eq!(registration.account(&scratch).owner, MLDSA44_VERIFIER);
    assert_eq!(registration.account(&scratch).data, registration.identity);

    let initialize = registration.instructions[0].clone();
    for landed in 1..=3 {
        consumed.extend(registration.step(1));
        let account = registration.account(&vector).clone();
        assert_eq!(account.lamports, registration.rent());
        let complete = account.data[64..96] == *MLDSA44_VERIFIER.as_ref();
        assert_eq!(complete, landed == 3);
        if complete {
            break;
        }
        assert_eq!(account.data[64..96], [0; 32]);
        assert_eq!(account.data.len(), landed * 10_240);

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
                Account::new(1_000_000_000, 72, &vector_core::PROGRAM_ID),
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

    let result = registration
        .mollusk
        .process_instruction(&initialize, &registration.accounts);
    assert_eq!(
        result.program_result,
        ProgramResult::Failure(ProgramError::AccountAlreadyInitialized)
    );
    assert_eq!(result.resulting_accounts, registration.accounts);

    consumed.extend(registration.step(1));
    assert_eq!(registration.account(&scratch).lamports, 0);
    assert_eq!(
        registration.account(&registration.payer).lamports,
        FUNDS - registration.rent()
    );
    println!(
        "mldsa44 initialize, by instruction (CreateAccount, Prepare, Initialize x3, Close): \
         {consumed:?} CUs"
    );
    assert_eq!(
        registration.advance().program_result,
        TransactionProgramResult::Success
    );
}

// The verifier's `Prepare` and `Close` of a scratch account.

/// A scratch account as System `CreateAccount` leaves it for `Prepare`.
fn unprepared() -> Account {
    Account::new(1_000_000_000, MLDSA44_IDENTITY_LEN, &MLDSA44_VERIFIER)
}

/// `Prepare` on `scratch`, which signs or not. One that fails changes
/// nothing.
fn prepare(scratch: Account, signs: bool) -> ProgramResult {
    let mut registration = Registration::new();
    let mut prepare = registration.instructions.remove(1);
    prepare.accounts[0].is_signer = signs;
    let accounts = [(registration.scratch, scratch)];
    let result = registration
        .mollusk
        .process_instruction(&prepare, &accounts);
    if result.program_result.is_err() {
        assert_eq!(result.resulting_accounts, accounts);
    }
    result.program_result
}

#[test]
fn prepare_fills_a_new_scratch_account() {
    assert_eq!(prepare(unprepared(), true), ProgramResult::Success);
}

/// Its signature is what says the account is new, and its creator's: no
/// one prepares another key into an account someone else is about to copy.
#[test]
fn prepare_refuses_a_scratch_account_that_does_not_sign() {
    assert_eq!(
        prepare(unprepared(), false),
        ProgramResult::Failure(ProgramError::MissingRequiredSignature)
    );
}

#[test]
fn prepare_refuses_an_account_of_another_program() {
    let mut account = unprepared();
    account.owner = Address::new_unique();
    assert_eq!(
        prepare(account, true),
        ProgramResult::Failure(ProgramError::InvalidAccountOwner)
    );
}

#[test]
fn prepare_refuses_an_account_of_another_length() {
    for len in [0, MLDSA44_IDENTITY_LEN - 4, MLDSA44_IDENTITY_LEN + 4] {
        let account = Account::new(1_000_000_000, len, &MLDSA44_VERIFIER);
        assert_eq!(
            prepare(account, true),
            ProgramResult::Failure(ProgramError::InvalidAccountData)
        );
    }
}

/// `Close` of `scratch`, with every lamport it holds, to a receiver that
/// holds `held`. `change` is made to the instruction first. One that fails
/// changes nothing.
fn close(scratch: Account, held: u64, change: impl FnOnce(&mut Instruction)) -> ProgramResult {
    let mut registration = Registration::new();
    let (payer, lamports) = (registration.payer, scratch.lamports);
    let mut close = registration.instructions.remove(5);
    change(&mut close);
    let accounts = [
        (registration.scratch, scratch),
        (payer, Account::new(held, 0, &Address::default())),
    ];
    let result = registration.mollusk.process_instruction(&close, &accounts);
    match &result.program_result {
        ProgramResult::Success => {
            assert_eq!(result.resulting_accounts[0].1.lamports, 0);
            assert_eq!(result.resulting_accounts[1].1.lamports, held + lamports);
        }
        _ => assert_eq!(result.resulting_accounts, accounts),
    }
    result.program_result
}

#[test]
fn close_sends_every_lamport_to_the_receiver() {
    for held in [0, 1, FUNDS] {
        assert_eq!(close(unprepared(), held, |_| ()), ProgramResult::Success);
    }
}

/// Only whoever holds the scratch account's key closes it.
#[test]
fn close_refuses_a_scratch_account_that_does_not_sign() {
    assert_eq!(
        close(unprepared(), 0, |close| close.accounts[0].is_signer = false),
        ProgramResult::Failure(ProgramError::MissingRequiredSignature)
    );
}

/// A signature is all `Close` asks, of any account. The runtime lets a
/// program spend only what its own accounts hold: here, a system account,
/// and a vector account.
#[test]
fn close_refuses_an_account_of_another_program() {
    for owner in [Address::default(), vector_core::PROGRAM_ID] {
        let mut account = unprepared();
        account.owner = owner;
        assert!(close(account, 0, |_| ()).is_err());
    }
}

/// The receiver would hold the lamports twice.
#[test]
fn close_refuses_the_scratch_account_as_its_own_receiver() {
    let to_itself = |close: &mut Instruction| close.accounts[1] = close.accounts[0].clone();
    assert!(close(unprepared(), 0, to_itself).is_err());
}

/// An identity is stored as given, so one that is no prepared key at all
/// lands too. Its account then verifies nothing.
#[test]
fn verify_refuses_an_identity_of_another_length() {
    let mut world = World::new();
    for len in [world.identity.len() - 4, world.identity.len() + 4] {
        world
            .account
            .data
            .resize(VectorAccount::HEADER_LEN + len, 0);
        world.assert_verify_fails(
            world.advance(&sign(&world.digest, &world.sk)),
            ProgramError::InvalidAccountData,
        );
    }
}

/// The identity of one key, with a signature another key made.
#[test]
fn verify_refuses_the_account_of_another_key() {
    let mut world = World::new();
    let (other_pk, other_sk) = keypair();
    let stored = mldsa44_identity(&other_pk);
    world.account.data[VectorAccount::HEADER_LEN..].copy_from_slice(&stored);
    // The account's own key no longer signs for it; the stored one does,
    // which is why only the address says whose account it is.
    world.assert_rejected(&sign(&world.digest, &world.sk));
    assert_eq!(
        world
            .advance(&sign(&world.digest, &other_sk))
            .program_result,
        TransactionProgramResult::Success
    );
}

/// An account at `NONCE`, and the message and digest of an empty advance
/// on it.
struct World {
    mollusk: Mollusk,
    sk: ml_dsa_44::PrivateKey,
    identity: Vec<u8>,
    vector: Address,
    account: Account,
    message: [u8; 32],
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
        let (message, digest) = advance_vector_digest(
            None,
            &AdvanceSigner::new(&MLDSA44, &identity),
            &NONCE,
            &[],
            &[],
            None,
        );
        Self {
            mollusk,
            sk,
            identity,
            vector,
            account,
            message,
            digest,
        }
    }

    fn accounts(&self) -> [(Address, Account); 1] {
        [(self.vector, self.account.clone())]
    }

    fn advance(&self, signature: &[u8]) -> TransactionResult {
        let advance = create_advance_instructions(
            None,
            &self.message,
            &[(AdvanceSigner::new(&MLDSA44, &self.identity), signature)],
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
        verify_offline(&world.identity, &NONCE, &signature),
        Ok(world.digest)
    );
    let [verify, advance]: [_; 2] = create_advance_instructions(
        None,
        &world.message,
        &[(AdvanceSigner::new(&MLDSA44, &world.identity), &signature)],
    )
    .try_into()
    .unwrap();
    let expected = expected_advanced_data(world.digest, &MLDSA44, &world.identity, &world.identity);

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

    // The same two again: the signature is over a digest of the nonce the
    // account has moved past.
    let replay = process_transaction(
        &world.mollusk,
        &[&verify, &advance],
        &result.resulting_accounts,
        &[],
    );
    assert_eq!(
        replay.program_result,
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
    );
    assert_eq!(replay.resulting_accounts, result.resulting_accounts);

    // The external signer must use the program's empty FIPS 204 context.
    let wrong_context = sk_sign_with_context(&world, b"another protocol");
    let mut tampered = signature;
    tampered[100] ^= 1;
    for invalid in [tampered, wrong_context] {
        assert_eq!(
            verify_offline(&world.identity, &NONCE, &invalid),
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
        "H5JWFnn11nnKqGojgC6J6XGPC25to45nNYhs3xVJu7uc"
    );
    assert_eq!(bump, 253);
    let post = create_passthrough_instruction(
        &[PassthroughSigner::vector(&MLDSA44, &identity)],
        &[create_withdraw_subinstruction(
            &MLDSA44, &identity, &receiver, 1234,
        )],
    );
    let (_, digest) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&MLDSA44, &identity),
        &NONCE,
        &[],
        &[post],
        None,
    );
    assert_eq!(
        digest,
        [
            165, 67, 195, 24, 198, 80, 242, 221, 61, 188, 131, 101, 254, 227, 22, 25, 189, 179, 37,
            172, 123, 152, 244, 136, 113, 152, 209, 41, 63, 136, 35, 112
        ]
    );
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    let (pk, sk) = keypair();
    let identity = mldsa44_identity(&pk);
    run_round_trip_spl(&MLDSA44, &identity, |nonce, pre, post| {
        let (message, digest) = advance_vector_digest(
            None,
            &AdvanceSigner::new(&MLDSA44, &identity),
            nonce,
            pre,
            post,
            None,
        );
        create_advance_instructions(
            None,
            &message,
            &[(AdvanceSigner::new(&MLDSA44, &identity), &sign(&digest, &sk))],
        )
    });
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

// With an Ed25519 signer: two verifier programs, one message.

/// The account and an Ed25519 account sign one `Advance`, and one
/// `Passthrough` withdraws from both. Returns the accounts, the transaction
/// `[ML-DSA-44 Verify, Ed25519 Verify, Advance, Passthrough]`, and the two
/// digests.
fn with_ed25519(world: &World) -> (Accounts, Vec<Instruction>, [[u8; 32]; 2]) {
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
        None,
        &signers,
        &[],
        core::slice::from_ref(&passthrough),
        None,
    );
    let digests = [
        signer_digest(&message, &NONCE, &world.vector, &[]),
        signer_digest(&message, &NONCE, &ed25519_vector, &[]),
    ];
    let mldsa44_signature = sign(&digests[0], &world.sk);
    let ed25519_signature = key.sign(&vector_core::signed(&digests[1])).to_bytes();
    let mut transaction = create_advance_instructions(
        None,
        &message,
        &[
            (signers[0], &mldsa44_signature),
            (signers[1], &ed25519_signature),
        ],
    );
    transaction.push(passthrough);
    (accounts, transaction, digests)
}

/// Two schemes, two verifier programs, one `Advance`: each `Verify` names
/// the same message, and each account moves to its own digest of it.
#[test]
fn mldsa44_and_ed25519_sign_one_advance() {
    let world = World::new();
    let (accounts, transaction, digests) = with_ed25519(&world);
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
    assert_eq!(mldsa44.1.data[..32], digests[0]);
    assert_eq!(ed25519.1.data[..32], digests[1]);
    assert_eq!(mldsa44.1.lamports, accounts[0].1.lamports - 1_000_000_000);
    assert_eq!(ed25519.1.lamports, FUNDS - 2_000_000_000);
    assert_eq!(receiver.1.lamports, 1_000_000 + 3_000_000_000);

    // Both nonces moved: the signatures are over digests of the old ones.
    let replayed = process_transaction(
        &world.mollusk,
        &transaction,
        &landed.resulting_accounts,
        &[],
    );
    assert_eq!(
        replayed.program_result,
        TransactionProgramResult::Failure(0, ProgramError::MissingRequiredSignature)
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
