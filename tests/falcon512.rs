//! Falcon-512: the Falcon verifier program checks the signature, in a
//! `Verify` instruction right before the `Advance`, and the Vector program
//! checks that `Verify` is of this transaction.
//!
//! The identity is the prepared form of the 897-byte wire public key, which
//! is what the account stores.

use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check},
    Mollusk,
};
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as _};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_system_interface::instruction::transfer;
use vector_core::{
    advance_message, advance_vector_digest, create_advance_instructions,
    create_close_subinstruction, create_initialize_falcon512, create_passthrough_instruction,
    create_withdraw_subinstruction, ed25519_pubkey, falcon512_identity, find_vector_pda,
    signer_digest, verify_advance, AdvanceEntry, AdvanceSigner, PassthroughSigner, Scheme, Signed,
    SignerNonce, VectorAccount, VerifyError, ED25519, FALCON512, FALCON512_SIGNATURE_LEN,
    FALCON512_VERIFIER, PROGRAM_ID,
};

use crate::common::{
    account_len, build_vector_account, expected_advanced_data, mollusk, process_transaction,
    run_round_trip_spl, NONCE,
};

/// Sign via PQClean and zero-pad the variable-length detached signature to
/// the wire-format 666 bytes the verifier expects.
fn sign(digest: &[u8; 32], sk: &falcon512::SecretKey) -> Vec<u8> {
    let mut signature = falcon512::detached_sign(&vector_core::signed(digest), sk)
        .as_bytes()
        .to_vec();
    assert!(signature.len() <= FALCON512_SIGNATURE_LEN);
    signature.resize(FALCON512_SIGNATURE_LEN, 0);
    signature
}

/// A new key, and the identity of its account.
fn keypair() -> (falcon512::SecretKey, Vec<u8>) {
    let (pk, sk) = falcon512::keypair();
    (
        sk,
        falcon512_identity(pk.as_bytes().try_into().unwrap())
            .unwrap()
            .to_vec(),
    )
}

/// `[verify, advance]` for `identity`, on `message` and carrying `signature`.
fn advance_ixs(identity: &[u8], message: &[u8; 32], signature: &[u8]) -> [Instruction; 2] {
    create_advance_instructions(
        None,
        message,
        &[(AdvanceSigner::new(&FALCON512, identity), signature)],
    )
    .try_into()
    .unwrap()
}

/// `[verify, advance]` for `identity` at `nonce`, signed over the
/// transaction they make with `post`, and the digest.
fn signed_advance(
    identity: &[u8],
    sk: &falcon512::SecretKey,
    nonce: &[u8; 32],
    post: &[Instruction],
) -> ([Instruction; 2], [u8; 32]) {
    let (message, digest) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&FALCON512, identity),
        nonce,
        &[],
        post,
        None,
    );
    (advance_ixs(identity, &message, &sign(&digest, sk)), digest)
}

#[test]
fn initialize() {
    let mollusk = mollusk();

    let (pk, _sk) = falcon512::keypair();
    let key = pk.as_bytes().try_into().unwrap();
    let identity = falcon512_identity(key).unwrap();

    let (system_program, system_program_account) = keyed_account_for_system_program();
    let (payer, payer_account) = (
        Address::new_unique(),
        Account::new(1_000_000_000, 0, &system_program),
    );
    let (vector, _bump) = find_vector_pda(&FALCON512, &identity);

    let init_ix = create_initialize_falcon512(&payer, key).unwrap();

    let accounts = vec![
        (payer, payer_account),
        (vector, Account::default()),
        (system_program, system_program_account),
    ];

    let result = mollusk.process_and_validate_instruction(
        &init_ix,
        &accounts,
        &[
            Check::success(),
            Check::account(&vector)
                .owner(&PROGRAM_ID)
                .space(account_len(&identity))
                .build(),
        ],
    );
    // The header names the verifier, and the key follows it as given.
    let data = &result.get_account(&vector).unwrap().data;
    assert_eq!(data[VectorAccount::HEADER_LEN..], identity);
    assert_eq!(&data[64..96], FALCON512_VERIFIER.as_ref());
    println!(
        "falcon512 initialize: {} CUs",
        result.compute_units_consumed
    );
}

/// An account at `NONCE` with nothing to do but advance.
struct World {
    mollusk: Mollusk,
    sk: falcon512::SecretKey,
    identity: Vec<u8>,
    vector: Address,
    account: Account,
}

impl World {
    fn new() -> Self {
        let mut mollusk = mollusk();
        mollusk.compute_budget.compute_unit_limit = 500_000;
        let (sk, identity) = keypair();
        let (vector, _) = find_vector_pda(&FALCON512, &identity);
        let account = build_vector_account(
            NONCE,
            &FALCON512,
            &identity,
            mollusk.sysvars.rent.minimum_balance(account_len(&identity)),
            &identity,
        );
        Self {
            mollusk,
            sk,
            identity,
            vector,
            account,
        }
    }

    /// The transaction fails at instruction `index` with a bad signature,
    /// and the account is as it was.
    fn assert_refused(&self, instructions: &[&Instruction], index: usize) {
        self.assert_fails(
            instructions,
            index,
            ProgramError::MissingRequiredSignature,
            &[],
        );
    }

    fn assert_fails(
        &self,
        instructions: &[&Instruction],
        index: usize,
        error: ProgramError,
        others: &[(Address, Account)],
    ) {
        let accounts = [&[(self.vector, self.account.clone())], others].concat();
        let result = process_transaction(&self.mollusk, instructions, &accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(index, error)
        );
        assert_eq!(result.resulting_accounts, accounts);
    }
}

#[test]
fn advance_empty() {
    let world = World::new();
    let ([verify, advance], digest) = signed_advance(&world.identity, &world.sk, &NONCE, &[]);

    let expected = expected_advanced_data(digest, &FALCON512, &world.identity, &world.identity);
    let result = process_transaction(
        &world.mollusk,
        &[&verify, &advance],
        &[(world.vector, world.account.clone())],
        &[
            Check::success(),
            Check::account(&world.vector).data(&expected).build(),
        ],
    );
    println!("falcon512 advance: {} CUs", result.compute_units_consumed);
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    let (sk, identity) = keypair();
    run_round_trip_spl(&FALCON512, &identity, |nonce, pre, post| {
        let (message, digest) = advance_vector_digest(
            None,
            &AdvanceSigner::new(&FALCON512, &identity),
            nonce,
            pre,
            post,
            None,
        );
        create_advance_instructions(
            None,
            &message,
            &[(
                AdvanceSigner::new(&FALCON512, &identity),
                &sign(&digest, &sk),
            )],
        )
    });
}

#[test]
fn close_via_advance() {
    let world = World::new();
    let vector_lamports = world.account.lamports;

    let eoa_starting_lamports = 10_000_000_000_u64;
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(eoa_starting_lamports, 0, &Address::default()),
    );

    let close_sub = create_close_subinstruction(&FALCON512, &world.identity, &eoa);
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&FALCON512, &world.identity)],
        &[close_sub],
    );
    let ([verify, advance], _) = signed_advance(
        &world.identity,
        &world.sk,
        &NONCE,
        std::slice::from_ref(&passthrough),
    );

    process_transaction(
        &world.mollusk,
        &[&verify, &advance, &passthrough],
        &[(world.vector, world.account.clone()), (eoa, eoa_account)],
        &[
            Check::success(),
            Check::account(&world.vector).lamports(0).build(),
            Check::account(&eoa)
                .lamports(eoa_starting_lamports + vector_lamports)
                .build(),
        ],
    );
}

#[test]
fn withdraw_via_advance() {
    let mut world = World::new();
    world.account.lamports += 5_000_000;
    let starting_vector_lamports = world.account.lamports;
    let withdraw_amount = 3_000_000u64;

    let eoa_starting_lamports = 10_000_000_000_u64;
    let (eoa, eoa_account) = (
        Address::new_unique(),
        Account::new(eoa_starting_lamports, 0, &Address::default()),
    );

    let withdraw_sub =
        create_withdraw_subinstruction(&FALCON512, &world.identity, &eoa, withdraw_amount);
    let passthrough = create_passthrough_instruction(
        &[PassthroughSigner::vector(&FALCON512, &world.identity)],
        &[withdraw_sub],
    );
    let ([verify, advance], _) = signed_advance(
        &world.identity,
        &world.sk,
        &NONCE,
        std::slice::from_ref(&passthrough),
    );

    process_transaction(
        &world.mollusk,
        &[&verify, &advance, &passthrough],
        &[(world.vector, world.account.clone()), (eoa, eoa_account)],
        &[
            Check::success(),
            Check::account(&world.vector)
                .lamports(starting_vector_lamports - withdraw_amount)
                .build(),
            Check::account(&eoa)
                .lamports(eoa_starting_lamports + withdraw_amount)
                .build(),
        ],
    );
}

// What the verifier refuses. Rejection of malformed Falcon signatures
// (encoding, padding, header, norm bound) is tested in `solana-falcon512`
// itself, against PQClean.

#[test]
fn verify_refuses_a_signature_of_another_key() {
    let world = World::new();
    let (message, digest) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&FALCON512, &world.identity),
        &NONCE,
        &[],
        &[],
        None,
    );
    let (other, _) = keypair();
    let [verify, advance] = advance_ixs(&world.identity, &message, &sign(&digest, &other));
    world.assert_refused(&[&verify, &advance], 0);
}

#[test]
fn verify_refuses_an_all_zero_signature() {
    let world = World::new();
    let (message, _) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&FALCON512, &world.identity),
        &NONCE,
        &[],
        &[],
        None,
    );
    let [verify, advance] = advance_ixs(&world.identity, &message, &[0; FALCON512_SIGNATURE_LEN]);
    world.assert_refused(&[&verify, &advance], 0);
}

/// Nobody signs what a `Verify` holds, so anyone can change it: a byte
/// more or less is no longer a signature.
#[test]
fn verify_refuses_a_signature_of_another_length() {
    let world = World::new();
    let ([verify, advance], _) = signed_advance(&world.identity, &world.sk, &NONCE, &[]);
    let mut longer = verify.clone();
    longer.data.push(0);
    let mut shorter = verify;
    shorter.data.pop();
    for verify in [longer, shorter] {
        world.assert_fails(
            &[&verify, &advance],
            0,
            ProgramError::InvalidInstructionData,
            &[],
        );
    }
}

/// The key never changes: a `Verify` that carries a next key is refused,
/// though the key signed the digest that covers it.
#[test]
fn verify_refuses_a_next_key() {
    let world = World::new();
    let (_, next_key) = keypair();
    let (message, digest) = advance_vector_digest(
        None,
        &AdvanceSigner {
            next_key: &next_key,
            ..AdvanceSigner::new(&FALCON512, &world.identity)
        },
        &NONCE,
        &[],
        &[],
        None,
    );
    let [verify, advance] = create_advance_instructions(
        None,
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&FALCON512, &world.identity)
            },
            &sign(&digest, &world.sk),
        )],
    )
    .try_into()
    .unwrap();
    world.assert_fails(
        &[&verify, &advance],
        0,
        ProgramError::InvalidInstructionData,
        &[],
    );
}

/// `Initialize` stores the key as given, so the verifier checks it every
/// time: an account whose key has a coefficient out of range never verifies.
#[test]
fn verify_refuses_an_account_whose_key_is_not_a_key() {
    let mut world = World::new();
    let mut identity = world.identity.clone();
    let last = identity.len() - 2;
    identity[last..].copy_from_slice(&u16::MAX.to_le_bytes());
    world.vector = find_vector_pda(&FALCON512, &identity).0;
    world.account = build_vector_account(NONCE, &FALCON512, &identity, 10_000_000, &identity);

    let ([verify, advance], _) = signed_advance(&identity, &world.sk, &NONCE, &[]);
    world.assert_fails(
        &[&verify, &advance],
        0,
        ProgramError::InvalidAccountData,
        &[],
    );
}

// What `Advance` refuses. In each of these the verifier says yes to a valid
// signature: it is the wrong question, and only `Advance` can tell.

/// A `Verify` of another message, which the key signed: as one from a
/// transaction that failed or expired would be.
#[test]
fn advance_refuses_a_verify_of_another_message() {
    let world = World::new();
    let old = [7; 32];
    let digest = signer_digest(&old, &NONCE, &world.vector, &[]);
    let [verify, advance] = advance_ixs(&world.identity, &old, &sign(&digest, &world.sk));
    world.assert_refused(&[&verify, &advance], 1);
}

#[test]
fn advance_refuses_to_go_without_its_verify() {
    let world = World::new();
    let ([_, advance], _) = signed_advance(&world.identity, &world.sk, &NONCE, &[]);
    world.assert_refused(&[&advance], 0);
}

/// The account names another verifier than the program that says yes.
#[test]
fn advance_refuses_the_verify_of_a_program_the_account_does_not_name() {
    let mut world = World::new();
    let scheme = Scheme {
        verifier: Address::new_unique(),
        ..FALCON512
    };
    world.vector = find_vector_pda(&scheme, &world.identity).0;
    world.account =
        build_vector_account(NONCE, &scheme, &world.identity, 10_000_000, &world.identity);

    // The Falcon verifier's `Verify`, on this account.
    let (message, digest) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&scheme, &world.identity),
        &NONCE,
        &[],
        &[],
        None,
    );
    let [mut verify, advance] = create_advance_instructions(
        None,
        &message,
        &[(
            AdvanceSigner::new(&scheme, &world.identity),
            &sign(&digest, &world.sk),
        )],
    )
    .try_into()
    .unwrap();
    verify.program_id = FALCON512_VERIFIER;
    world.assert_refused(&[&verify, &advance], 1);
}

/// Something runs between the `Verify` and the `Advance`.
#[test]
fn advance_refuses_a_verify_that_is_not_right_before_it() {
    let world = World::new();
    let (system_program, _) = keyed_account_for_system_program();
    let (from, to) = (Address::new_unique(), Address::new_unique());
    let between = transfer(&from, &to, 1);
    let others = [
        (from, Account::new(1_000_000_000, 0, &system_program)),
        (to, Account::new(1_000_000_000, 0, &system_program)),
    ];

    // Signed as it will run, the transfer before the advance.
    let (message, digest) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&FALCON512, &world.identity),
        &NONCE,
        std::slice::from_ref(&between),
        &[],
        None,
    );
    let [verify, advance] = advance_ixs(&world.identity, &message, &sign(&digest, &world.sk));
    world.assert_fails(
        &[&verify, &between, &advance],
        2,
        ProgramError::MissingRequiredSignature,
        &others,
    );
}

/// A `Verify` on another account of the same key and verifier.
#[test]
fn advance_refuses_a_verify_of_another_account() {
    let world = World::new();
    let (_, other) = keypair();
    let twin_address = find_vector_pda(&FALCON512, &other).0;
    // The other account holds the same key, which signed this message for
    // it: the signature verifies there.
    let (message, _) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&FALCON512, &world.identity),
        &NONCE,
        &[],
        &[],
        None,
    );
    let digest = signer_digest(&message, &NONCE, &twin_address, &[]);
    let [mut verify, advance] = advance_ixs(&world.identity, &message, &sign(&digest, &world.sk));
    verify.accounts[0].pubkey = twin_address;
    let twin = build_vector_account(NONCE, &FALCON512, &other, 10_000_000, &world.identity);
    world.assert_fails(
        &[&verify, &advance],
        1,
        ProgramError::MissingRequiredSignature,
        &[(verify.accounts[0].pubkey, twin)],
    );
}

/// An Ed25519 signer, then two Falcon-512 ones: the `Verify`s come before
/// the `Advance` in the signers' order, each of its own verifier.
#[test]
fn advance_with_other_signers_takes_each_verify_in_its_place() {
    use ed25519_dalek::Signer as _;

    let mut mollusk = mollusk();
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    let alice = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let alice_identity = ed25519_pubkey(&alice).to_vec();
    let (bob, bob_identity) = keypair();
    let (carol, carol_identity) = keypair();

    let signers = [
        AdvanceSigner::new(&ED25519, &alice_identity),
        AdvanceSigner::new(&FALCON512, &bob_identity),
        AdvanceSigner::new(&FALCON512, &carol_identity),
    ];
    let accounts: Vec<(Address, Account)> = signers
        .iter()
        .map(|signer| {
            (
                find_vector_pda(signer.scheme, signer.identity).0,
                build_vector_account(
                    NONCE,
                    signer.scheme,
                    signer.identity,
                    10_000_000,
                    signer.identity,
                ),
            )
        })
        .collect();

    let message = advance_message(None, &signers, &[], &[], None);
    let digests: Vec<[u8; 32]> = accounts
        .iter()
        .map(|(vector, _)| signer_digest(&message, &NONCE, vector, &[]))
        .collect();
    let signatures = [
        alice
            .sign(&vector_core::signed(&digests[0]))
            .to_bytes()
            .to_vec(),
        sign(&digests[1], &bob),
        sign(&digests[2], &carol),
    ];
    let signed: Vec<Signed> = signers
        .iter()
        .zip(&signatures)
        .map(|(&signer, signature)| (signer, &signature[..]))
        .collect();
    let [alices, bobs, carols, advance] = &create_advance_instructions(None, &message, &signed)[..]
    else {
        panic!("one Verify for each signer, then the advance");
    };

    let mut checks = vec![Check::success()];
    checks.extend(
        accounts
            .iter()
            .zip(&digests)
            .map(|((vector, _), digest)| Check::account(vector).data_slice(0, digest).build()),
    );
    process_transaction(
        &mollusk,
        &[alices, bobs, carols, advance],
        &accounts,
        &checks,
    );

    // Bob's and Carol's the other way around: both still verify, and
    // neither is in its place.
    let result = process_transaction(&mollusk, &[alices, carols, bobs, advance], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(3, ProgramError::MissingRequiredSignature)
    );
}

/// The client's offline check runs the verifier's own code.
#[test]
fn the_offline_check_is_the_verifiers() {
    let world = World::new();
    let signer = AdvanceSigner::new(&FALCON512, &world.identity);
    let (_, digest) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&FALCON512, &world.identity),
        &NONCE,
        &[],
        &[],
        None,
    );
    let signature = sign(&digest, &world.sk);
    let check = |nonce: &[u8; 32], signature: &[u8]| {
        verify_advance(
            None,
            &[AdvanceEntry::new(
                signer,
                SignerNonce::Vector(*nonce),
                signature,
            )],
            &[],
            &[],
            None,
            None,
        )
        .map(|digests| digests[0])
    };

    assert_eq!(check(&NONCE, &signature), Ok(digest));
    assert_eq!(
        check(&NONCE, &vec![0; signature.len()]),
        Err(VerifyError::SignatureInvalid)
    );
    assert_eq!(
        check(&[0x02; 32], &signature),
        Err(VerifyError::SignatureInvalid)
    );
}
