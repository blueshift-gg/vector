//! Falcon-512, an adapter account: the Vector program checks the digest and
//! the Falcon verifier program checks the signature, in a `Verify`
//! instruction right before the `Advance`.
//!
//! The identity is the verifier, the lengths and the prepared form of the
//! 897-byte wire public key, which is also what the account stores.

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
use vector_adapter::{
    create_initialize_falcon512, falcon512_identity, FALCON512, FALCON512_VERIFIER,
};
use vector_core::{
    adapter_identity, adapter_scheme, adapter_signature, advance_message, advance_vector_digest,
    create_advance_instruction, create_close_subinstruction, create_multi_advance_instruction,
    create_passthrough_instruction, create_verify_instructions, create_withdraw_subinstruction,
    ed25519_pubkey, find_vector_pda, signer_digest, verify_advance_signature, AdvanceSigner,
    Lengths, Pointer, VerifyError, ED25519, NEVER_EXPIRES, PROGRAM_ID,
};

use crate::common::{
    build_vector_account, expected_advanced_data, mollusk, process_transaction, run_round_trip_spl,
    NONCE,
};

/// Sign via PQClean and zero-pad the variable-length detached signature to
/// the wire-format 666 bytes the verifier expects.
fn sign(digest: &[u8; 32], sk: &falcon512::SecretKey) -> Vec<u8> {
    let mut signature = falcon512::detached_sign(&vector_core::signed(digest), sk)
        .as_bytes()
        .to_vec();
    assert!(signature.len() <= vector_falcon512::LENGTHS.signature);
    signature.resize(vector_falcon512::LENGTHS.signature, 0);
    signature
}

/// A new key, and the identity of its account.
fn keypair() -> (falcon512::SecretKey, Vec<u8>) {
    let (pk, sk) = falcon512::keypair();
    (
        sk,
        falcon512_identity(pk.as_bytes().try_into().unwrap()).unwrap(),
    )
}

/// The `Verify` of an advance by `identity` alone, with nothing before it.
fn verify(identity: &[u8]) -> Instruction {
    let [verify] = create_verify_instructions(&[AdvanceSigner::new(&FALCON512, identity)], 0)
        .try_into()
        .unwrap();
    verify
}

/// `[verify, advance]` for `identity` at `nonce`, signed over the
/// transaction they make with `post`, and the digest.
fn signed_advance(
    identity: &[u8],
    sk: &falcon512::SecretKey,
    nonce: &[u8; 32],
    post: &[Instruction],
) -> ([Instruction; 2], [u8; 32]) {
    let verify = verify(identity);
    let digest = advance_vector_digest(
        &FALCON512,
        nonce,
        identity,
        std::slice::from_ref(&verify),
        post,
        None,
    );
    let signature = adapter_signature(&digest, &sign(&digest, sk));
    let advance = create_advance_instruction(&FALCON512, identity, &signature);
    ([verify, advance], digest)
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
                .space(FALCON512.account_len)
                .build(),
        ],
    );
    // The account stores the verifier, the lengths and the key, as given.
    let stored =
        &result.get_account(&vector).unwrap().data[vector_core::VectorAccount::HEADER_LEN..];
    assert_eq!(stored, identity);
    assert_eq!(&stored[..32], FALCON512_VERIFIER.as_ref());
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
            mollusk.sysvars.rent.minimum_balance(FALCON512.account_len),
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
        self.assert_refused_with(instructions, index, &[]);
    }

    fn assert_refused_with(
        &self,
        instructions: &[&Instruction],
        index: usize,
        others: &[(Address, Account)],
    ) {
        let accounts = [&[(self.vector, self.account.clone())], others].concat();
        let result = process_transaction(&self.mollusk, instructions, &accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(index, ProgramError::MissingRequiredSignature)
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
    run_round_trip_spl(&FALCON512, &identity, &identity, |nonce, pre, post| {
        let digest = advance_vector_digest(&FALCON512, nonce, &identity, pre, post, None);
        let signature = adapter_signature(&digest, &sign(&digest, &sk));
        create_advance_instruction(&FALCON512, &identity, &signature)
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
    let passthrough = create_passthrough_instruction(&FALCON512, &world.identity, &[close_sub]);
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
    let passthrough = create_passthrough_instruction(&FALCON512, &world.identity, &[withdraw_sub]);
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
    let ([verify, _], digest) = signed_advance(&world.identity, &world.sk, &NONCE, &[]);
    let (other, _) = keypair();
    let signature = adapter_signature(&digest, &sign(&digest, &other));
    let advance = create_advance_instruction(&FALCON512, &world.identity, &signature);
    world.assert_refused(&[&verify, &advance], 0);
}

#[test]
fn verify_refuses_an_all_zero_signature() {
    let world = World::new();
    let ([verify, _], digest) = signed_advance(&world.identity, &world.sk, &NONCE, &[]);
    let signature = adapter_signature(&digest, &[0; vector_falcon512::LENGTHS.signature]);
    let advance = create_advance_instruction(&FALCON512, &world.identity, &signature);
    world.assert_refused(&[&verify, &advance], 0);
}

/// The lengths are the account's, and the verifier reads the entry by them:
/// an account that stores another signature length never verifies.
#[test]
fn verify_refuses_an_account_that_stores_other_lengths() {
    let mut world = World::new();
    let lengths = Lengths {
        signature: vector_falcon512::LENGTHS.signature - 1,
        ..vector_falcon512::LENGTHS
    };
    let key = &world.identity[world.identity.len() - vector_falcon512::IDENTITY_LEN..];
    let identity = adapter_identity(&FALCON512_VERIFIER, lengths, key);
    let scheme = adapter_scheme(vector_falcon512::IDENTITY_LEN, lengths, FALCON512.advance);
    world.vector = find_vector_pda(&scheme, &identity).0;
    world.account = build_vector_account(NONCE, &scheme, &identity, 10_000_000, &identity);

    let signer = AdvanceSigner::new(&scheme, &identity);
    let [verify] = create_verify_instructions(&[signer], 0).try_into().unwrap();
    let digest = advance_vector_digest(
        &scheme,
        &NONCE,
        &identity,
        std::slice::from_ref(&verify),
        &[],
        None,
    );
    let signature = &sign(&digest, &world.sk)[..lengths.signature];
    let advance =
        create_advance_instruction(&scheme, &identity, &adapter_signature(&digest, signature));
    let accounts = [(world.vector, world.account.clone())];
    let result = process_transaction(&world.mollusk, &[&verify, &advance], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, ProgramError::InvalidInstructionData)
    );
}

// What `Advance` refuses. In each of these the verifier says yes to a valid
// signature: it is the wrong question, and only `Advance` can tell.

/// A signature the key made over another digest, as one from a transaction
/// that failed or expired would be.
#[test]
fn advance_refuses_a_signature_over_another_digest() {
    let world = World::new();
    let verify = verify(&world.identity);
    let old = [7; 32];
    let signature = adapter_signature(&old, &sign(&old, &world.sk));
    let advance = create_advance_instruction(&FALCON512, &world.identity, &signature);
    world.assert_refused(&[&verify, &advance], 1);
}

#[test]
fn advance_refuses_to_go_without_its_verify() {
    let world = World::new();
    let digest = advance_vector_digest(&FALCON512, &NONCE, &world.identity, &[], &[], None);
    let signature = adapter_signature(&digest, &sign(&digest, &world.sk));
    let advance = create_advance_instruction(&FALCON512, &world.identity, &signature);
    world.assert_refused(&[&advance], 0);
}

/// The key signed an old digest, and the old entry rides in the `Verify`'s
/// own data, which points at it. The advance carries the right digest and a
/// signature nobody made.
#[test]
fn advance_refuses_a_verify_pointed_at_another_entry() {
    let world = World::new();
    let old = [7; 32];
    let mut verify = verify(&world.identity);
    let planted = Pointer {
        instruction: 0,
        entry: Pointer::LEN as u16,
        ..Pointer::from_bytes(&verify.data).unwrap()
    };
    verify.data = [
        &planted.to_bytes()[..],
        &adapter_signature(&old, &sign(&old, &world.sk)),
    ]
    .concat();

    let digest = advance_vector_digest(
        &FALCON512,
        &NONCE,
        &world.identity,
        std::slice::from_ref(&verify),
        &[],
        None,
    );
    let signature = adapter_signature(&digest, &[0; vector_falcon512::LENGTHS.signature]);
    let advance = create_advance_instruction(&FALCON512, &world.identity, &signature);
    world.assert_refused(&[&verify, &advance], 1);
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

    let verify = verify(&identity);
    let digest = advance_vector_digest(
        &FALCON512,
        &NONCE,
        &identity,
        std::slice::from_ref(&verify),
        &[],
        None,
    );
    let signature = adapter_signature(&digest, &sign(&digest, &world.sk));
    let advance = create_advance_instruction(&FALCON512, &identity, &signature);
    let result = process_transaction(
        &world.mollusk,
        &[&verify, &advance],
        &[(world.vector, world.account.clone())],
        &[],
    );
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(0, ProgramError::InvalidAccountData)
    );
}

/// The account names another verifier than the program that says yes.
#[test]
fn advance_refuses_the_verify_of_a_program_the_account_does_not_name() {
    let mut world = World::new();
    let key = &world.identity[world.identity.len() - vector_falcon512::IDENTITY_LEN..];
    let identity = adapter_identity(&Address::new_unique(), vector_falcon512::LENGTHS, key);
    world.vector = find_vector_pda(&FALCON512, &identity).0;
    world.account = build_vector_account(NONCE, &FALCON512, &identity, 10_000_000, &identity);

    // The Falcon verifier's `Verify`, on this account.
    let mut verify = verify(&identity);
    verify.program_id = FALCON512_VERIFIER;
    let digest = advance_vector_digest(
        &FALCON512,
        &NONCE,
        &identity,
        std::slice::from_ref(&verify),
        &[],
        None,
    );
    let signature = adapter_signature(&digest, &sign(&digest, &world.sk));
    let advance = create_advance_instruction(&FALCON512, &identity, &signature);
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

    // Signed as it will run: the `Verify` points at instruction 2.
    let mut verify = verify(&world.identity);
    let pointer = Pointer {
        instruction: 2,
        ..Pointer::from_bytes(&verify.data).unwrap()
    };
    verify.data = pointer.to_bytes().to_vec();
    let digest = advance_vector_digest(
        &FALCON512,
        &NONCE,
        &world.identity,
        &[verify.clone(), between.clone()],
        &[],
        None,
    );
    let signature = adapter_signature(&digest, &sign(&digest, &world.sk));
    let advance = create_advance_instruction(&FALCON512, &world.identity, &signature);
    world.assert_refused_with(&[&verify, &between, &advance], 2, &others);
}

/// A `Verify` on another account of the same key and verifier.
#[test]
fn advance_refuses_a_verify_of_another_account() {
    let world = World::new();
    let (_, other) = keypair();
    let mut verify = verify(&world.identity);
    verify.accounts[0].pubkey = find_vector_pda(&FALCON512, &other).0;
    // The other account holds the same key, so the signature verifies there.
    let twin = build_vector_account(NONCE, &FALCON512, &other, 10_000_000, &world.identity);

    let digest = advance_vector_digest(
        &FALCON512,
        &NONCE,
        &world.identity,
        std::slice::from_ref(&verify),
        &[],
        None,
    );
    let signature = adapter_signature(&digest, &sign(&digest, &world.sk));
    let advance = create_advance_instruction(&FALCON512, &world.identity, &signature);
    world.assert_refused_with(
        &[&verify, &advance],
        1,
        &[(verify.accounts[0].pubkey, twin)],
    );
}

/// An Ed25519 signer, then two Falcon-512 ones: each `Verify` points at its
/// own signer's part of the data, and the first adapter signer's is the one
/// nearest the `Advance`.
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

    let verifies = create_verify_instructions(&signers, 0);
    let message = advance_message(NEVER_EXPIRES, &signers, &verifies, &[], None);
    let digests: Vec<[u8; 32]> = accounts
        .iter()
        .map(|(vector, _)| signer_digest(&message, &NONCE, vector, &[]))
        .collect();
    let signatures = [
        alice
            .sign(&vector_core::signed(&digests[0]))
            .to_bytes()
            .to_vec(),
        adapter_signature(&digests[1], &sign(&digests[1], &bob)),
        adapter_signature(&digests[2], &sign(&digests[2], &carol)),
    ];
    let signed: Vec<(AdvanceSigner, &[u8])> = signers
        .iter()
        .zip(&signatures)
        .map(|(&signer, signature)| (signer, &signature[..]))
        .collect();
    let advance = create_multi_advance_instruction(NEVER_EXPIRES, &signed);

    // Carol's `Verify`, then Bob's, then the advance.
    let [carols, bobs] = &verifies[..] else {
        panic!("one Verify for each Falcon signer");
    };
    assert_eq!(carols.accounts[0].pubkey, accounts[2].0);
    let mut checks = vec![Check::success()];
    checks.extend(
        accounts
            .iter()
            .zip(&digests)
            .map(|((vector, _), digest)| Check::account(vector).data_slice(0, digest).build()),
    );
    process_transaction(&mollusk, &[carols, bobs, &advance], &accounts, &checks);

    // The other way around, both still verify, and neither is in its place.
    let result = process_transaction(&mollusk, &[bobs, carols, &advance], &accounts, &[]);
    assert_eq!(
        result.program_result,
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
}

/// The client's offline check runs the verifier's own code: the digest
/// alone is not a signature, and nothing verifies without its `Verify`.
#[test]
fn the_offline_check_is_the_verifiers() {
    let world = World::new();
    let signer = AdvanceSigner::new(&FALCON512, &world.identity);
    let pre = [verify(&world.identity)];
    let digest = advance_vector_digest(&FALCON512, &NONCE, &world.identity, &pre, &[], None);
    let signature = sign(&digest, &world.sk);
    let check = |nonce: &[u8; 32], pre: &[Instruction], signature: &[u8]| {
        verify_advance_signature(
            signer,
            nonce,
            pre,
            &[],
            None,
            &adapter_signature(&digest, signature),
        )
    };

    assert_eq!(check(&NONCE, &pre, &signature), Ok(digest));
    assert_eq!(
        check(&NONCE, &pre, &vec![0; signature.len()]),
        Err(VerifyError::SignatureInvalid)
    );
    assert_eq!(
        check(&[0x02; 32], &pre, &signature),
        Err(VerifyError::SignatureInvalid)
    );
    assert_eq!(
        check(&NONCE, &[], &signature),
        Err(VerifyError::NotVerified)
    );
}
