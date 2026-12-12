//! Boundary values for the secp256k1 and EIP-191 schemes: signature scalars
//! at and beyond the group order, high-S, wrong message or key, edge-case
//! public keys, and every recovery byte `v`.
//!
//! The Wycheproof ECDSA secp256k1 SHA-256 vectors are on this machine (in the
//! `libsecp256k1` crate), but they are not used here: they sign arbitrary
//! messages, while an `Advance` only verifies the SHA-256 of `"vector:" ||
//! message` for a message the transaction determines. So the cases below are
//! generated with `k256`; none of them is a Wycheproof vector.

use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey as Secp256k1SigningKey};
use mollusk_svm::{program::keyed_account_for_system_program, result::Check};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_initialize_instruction, find_vector_pda,
    signed, AdvanceSigner,
};

use crate::common::{account_len, build_vector_account, mollusk, process_transaction, NONCE};
use crate::keys::{
    eip191_envelope_hash, eip191_eth_address, secp256k1_compressed_pubkey, EIP191, SECP256K1,
};

/// The order of the group, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// The field's prime, big-endian.
const P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];

fn key_from(private: [u8; 32]) -> Secp256k1SigningKey {
    Secp256k1SigningKey::from_bytes(&private.into()).unwrap()
}

/// The private key `k`, for a small `k`.
fn small(k: u8) -> Secp256k1SigningKey {
    let mut private = [0u8; 32];
    private[31] = k;
    key_from(private)
}

/// `n - 1`, the private key of `-G`.
fn n_minus_one() -> Secp256k1SigningKey {
    let mut private = N;
    private[31] -= 1;
    key_from(private)
}

/// `N` with its last byte raised by `add` (no carry for the values used).
fn n_plus(add: u8) -> [u8; 32] {
    let mut value = N;
    value[31] += add;
    value
}

fn rs(r: &[u8; 32], s: &[u8; 32]) -> [u8; 64] {
    [&r[..], &s[..]].concat().try_into().unwrap()
}

/// A secp256k1 account for `key`, and the message of an empty
/// `Advance` on it.
struct Account1 {
    identity: [u8; 33],
    vector: Address,
    accounts: Vec<(Address, Account)>,
    message: [u8; 32],
}

fn world(key: &Secp256k1SigningKey) -> Account1 {
    world_of(&secp256k1_compressed_pubkey(key))
}

/// As [`world`], for 33 bytes that may not be a key.
fn world_of(key: &[u8; 33]) -> Account1 {
    let identity = *key;
    let (vector, _) = find_vector_pda(&SECP256K1, &identity);
    let lamports = mollusk()
        .sysvars
        .rent
        .minimum_balance(account_len(&identity));
    let accounts = vec![(
        vector,
        build_vector_account(NONCE, &SECP256K1, &identity, lamports, &identity),
    )];
    let message = advance_message(
        &[(AdvanceSigner::new(&SECP256K1, &identity), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    Account1 {
        identity,
        vector,
        accounts,
        message,
    }
}

/// What the program verifies against: the SHA-256 of `"vector:" || message`.
fn prehash(message: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(signed(message)).into()
}

/// The `r || s` of `key` over `prehash`, `s` low.
fn sign(key: &Secp256k1SigningKey, prehash: &[u8; 32]) -> [u8; 64] {
    let (signature, _): (Signature, _) = key.sign_prehash(prehash).unwrap();
    signature.to_bytes().into()
}

/// Run an advance with `signature` in its `Verify`, on `world`'s account;
/// `None` is success.
fn advance(world: &Account1, signature: &[u8], expected: Option<ProgramError>) {
    let ixs = create_advance_instructions(
        &world.message,
        &[(AdvanceSigner::new(&SECP256K1, &world.identity), signature)],
        None,
    );
    let check = match expected {
        None => Check::success(),
        Some(error) => Check::err(error),
    };
    process_transaction(
        &mollusk(),
        &ixs.iter().collect::<Vec<_>>(),
        &world.accounts,
        &[check],
    );
}

const REJECTED: Option<ProgramError> = Some(ProgramError::MissingRequiredSignature);

#[test]
fn a_valid_signature_is_the_control() {
    let world = world(&small(3));
    advance(&world, &sign(&small(3), &prehash(&world.message)), None);
}

/// `(r, n - s)` verifies too. It is harmless here: a signature is no nonce,
/// nothing is keyed on its bytes, and the nonce that stops replay is the
/// message, which the signature does not change.
#[test]
fn the_high_s_twin_of_a_valid_signature_is_accepted() {
    let key = small(3);
    let world = world(&key);
    let (signature, _): (Signature, _) = key.sign_prehash(&prehash(&world.message)).unwrap();
    let high_s: [u8; 32] = (-*signature.s().as_ref()).to_bytes().into();
    assert!(high_s > signature.s().to_bytes().into());
    let r: [u8; 32] = signature.r().to_bytes().into();
    advance(&world, &rs(&r, &high_s), None);
}

#[test]
fn scalars_at_and_beyond_the_group_order_fail() {
    let key = small(3);
    let world = world(&key);
    let good = sign(&key, &prehash(&world.message));
    let (good_r, good_s): ([u8; 32], [u8; 32]) = (
        good[..32].try_into().unwrap(),
        good[32..].try_into().unwrap(),
    );
    let bad = [
        [0u8; 32],
        N,
        n_plus(1),
        [0xff; 32],
        // n + (a real r) would equal r modulo n if the check were missing.
        n_plus(good_r[31]),
    ];
    for value in bad {
        advance(&world, &rs(&value, &good_s), REJECTED);
        advance(&world, &rs(&good_r, &value), REJECTED);
    }
    // Both at once, and the all-zero signature.
    advance(&world, &[0u8; 64], REJECTED);
    advance(&world, &rs(&N, &N), REJECTED);
    advance(&world, &[0xff; 64], REJECTED);
    // r = 1 and s = 1 are in range, and are not this signature.
    let mut one = [0u8; 32];
    one[31] = 1;
    advance(&world, &rs(&one, &good_s), REJECTED);
    advance(&world, &rs(&good_r, &one), REJECTED);
    // A real signature with a bit flipped in each half.
    for bit in [0usize, 100, 255, 256, 400, 511] {
        let mut flipped = good;
        flipped[bit / 8] ^= 1 << (bit % 8);
        advance(&world, &flipped, REJECTED);
    }
}

#[test]
fn a_signature_for_a_different_message_fails() {
    let key = small(3);
    let world = world(&key);
    let other_message = [0x42u8; 32];
    assert_ne!(other_message, world.message);
    advance(&world, &sign(&key, &prehash(&other_message)), REJECTED);
    // The bare message, and the message's own hash, without the prefix.
    advance(&world, &sign(&key, &world.message), REJECTED);
    advance(
        &world,
        &sign(&key, &Sha256::digest(world.message).into()),
        REJECTED,
    );
}

#[test]
fn a_signature_under_a_different_key_fails() {
    let world = world(&small(3));
    advance(&world, &sign(&small(4), &prehash(&world.message)), REJECTED);
    advance(
        &world,
        &sign(&n_minus_one(), &prehash(&world.message)),
        REJECTED,
    );
}

/// The generator, its negation and its double are valid keys, and sign.
#[test]
fn keys_at_the_generator_initialize_and_sign() {
    for key in [small(1), n_minus_one(), small(2)] {
        let identity = secp256k1_compressed_pubkey(&key);
        let (system, system_account) = keyed_account_for_system_program();
        let payer = Address::new_unique();
        let (vector, _) = find_vector_pda(&SECP256K1, &identity);
        let init = create_initialize_instruction(&payer, &SECP256K1, &identity);
        let result = mollusk().process_instruction(
            &init,
            &[
                (payer, Account::new(1_000_000_000, 0, &system)),
                (vector, Account::default()),
                (system, system_account),
                (
                    SECP256K1,
                    mollusk_svm::program::create_program_account_loader_v3(&SECP256K1),
                ),
            ],
        );
        assert!(result.program_result.is_ok(), "{identity:02x?}");

        let world = world(&key);
        assert_eq!(world.vector, vector);
        advance(&world, &sign(&key, &prehash(&world.message)), None);
        // And no other key's signature passes for it.
        advance(&world, &sign(&small(5), &prehash(&world.message)), REJECTED);
    }
}

fn compressed(prefix: u8, x: &[u8; 32]) -> [u8; 33] {
    let mut key = [0u8; 33];
    key[0] = prefix;
    key[1..].copy_from_slice(x);
    key
}

/// `Initialize` stores a key as given, so the verifier is what refuses one
/// that is not a key: no signature passes for it.
#[test]
fn edge_case_public_keys_never_verify() {
    let mut generator_x = [0u8; 32];
    generator_x.copy_from_slice(&secp256k1_compressed_pubkey(&small(1))[1..]);

    // x = 0, n, p and 2^256-1 under both parities, and a valid x under a
    // prefix that does not mean compressed. Where x has a point (x = n),
    // nobody knows its private key.
    let keys = [[0; 32], N, P, [0xff; 32]]
        .into_iter()
        .flat_map(|x| [compressed(2, &x), compressed(3, &x)])
        .chain([0x00, 0x01, 0x04, 0x05, 0xff].map(|prefix| compressed(prefix, &generator_x)));
    for key in keys {
        let world = world_of(&key);
        let signature = sign(&small(1), &prehash(&world.message));
        advance(&world, &signature, REJECTED);
    }
}

/// Keccak-256 (the `sha3` crate is not a dependency of these tests).
fn keccak256(input: &[u8]) -> [u8; 32] {
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const ROT: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    const RATE: usize = 136;
    let mut padded = input.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    *padded.last_mut().unwrap() |= 0x80;
    let mut state = [0u64; 25];
    for block in padded.chunks(RATE) {
        for (i, lane) in block.chunks(8).enumerate() {
            state[i] ^= u64::from_le_bytes(lane.try_into().unwrap());
        }
        for rc in RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    state[x + 5 * y] ^= d;
                }
            }
            let mut last = state[1];
            for i in 0..24 {
                let next = state[PI[i]];
                state[PI[i]] = last.rotate_left(ROT[i]);
                last = next;
            }
            for y in 0..5 {
                let row: [u64; 5] = std::array::from_fn(|x| state[x + 5 * y]);
                for x in 0..5 {
                    state[x + 5 * y] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
                }
            }
            state[0] ^= rc;
        }
    }
    let mut out = [0u8; 32];
    for (i, lane) in state[..4].iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// `[verify, advance]`, the accounts, and the message.
type Eip191Advance = (Vec<Instruction>, Vec<(Address, Account)>, [u8; 32]);

/// An EIP-191 account and an advance signed for it by `key`. Its `v` is the
/// last byte of the `Verify`'s data.
fn eip191_advance(key: &Secp256k1SigningKey) -> Eip191Advance {
    let identity = eip191_eth_address(key);
    let (vector, _) = find_vector_pda(&EIP191, &identity);
    let lamports = mollusk()
        .sysvars
        .rent
        .minimum_balance(account_len(&identity));
    let accounts = vec![(
        vector,
        build_vector_account(NONCE, &EIP191, &identity, lamports, &identity),
    )];
    let message = advance_message(
        &[(AdvanceSigner::new(&EIP191, &identity), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let (signature, recovery): (Signature, _) =
        key.sign_prehash(&eip191_envelope_hash(&message)).unwrap();
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery.to_byte();
    (
        create_advance_instructions(
            &message,
            &[(AdvanceSigner::new(&EIP191, &identity), &bytes)],
            None,
        ),
        accounts,
        message,
    )
}

fn run_with_v(
    ixs: &[Instruction],
    accounts: &[(Address, Account)],
    v: u8,
    expected: Option<ProgramError>,
) {
    let mut ixs = ixs.to_vec();
    *ixs[0].data.last_mut().unwrap() = v;
    let check = match expected {
        None => Check::success(),
        Some(error) => Check::err(error),
    };
    process_transaction(
        &mollusk(),
        &ixs.iter().collect::<Vec<_>>(),
        accounts,
        &[check],
    );
}

#[test]
fn eip191_takes_only_the_recovery_ids_v() {
    for k in [3u8, 4, 5, 6] {
        let (ix, accounts, _) = eip191_advance(&small(k));
        let recovery = *ix[0].data.last().unwrap();
        assert!(recovery <= 1);
        let wrong = 1 - recovery;

        // The right id as 0 or 1, and as 27 or 28.
        for v in [recovery, recovery + 27] {
            run_with_v(&ix, &accounts, v, None);
        }
        // The other id recovers another key, and 2 and 3 no key or another.
        for v in [wrong, wrong + 27, 2, 3, 29, 30] {
            run_with_v(&ix, &accounts, v, REJECTED);
        }
        // Not recovery ids: no other byte is taken for one.
        for v in [4, 26, 31, recovery + 54, 255] {
            run_with_v(
                &ix,
                &accounts,
                v,
                Some(ProgramError::InvalidInstructionData),
            );
        }
    }
}

#[test]
fn eip191_refuses_a_personal_sign_of_another_length() {
    let key = small(3);
    let (ix, accounts, message) = eip191_advance(&key);
    let keccak = |length: &str, message: &[u8]| -> [u8; 32] {
        keccak256(
            &[
                format!("\x19Ethereum Signed Message:\n{length}").as_bytes(),
                message,
            ]
            .concat(),
        )
    };
    // The 32 bytes of the message alone, and the 39 bytes under another
    // length, are the messages a careless wallet flow would sign.
    let other = [
        keccak("32", &message),
        keccak("32", &signed(&message)),
        keccak("39", &message),
        keccak("7", b"vector:"),
    ];
    // The control: the envelope the program means (this also checks `keccak256`).
    assert_eq!(
        keccak("39", &signed(&message)),
        eip191_envelope_hash(&message)
    );
    for hash in other {
        for v in [0u8, 1] {
            let (signature, _): (Signature, _) = key.sign_prehash(&hash).unwrap();
            let mut ix = ix.clone();
            let end = ix[0].data.len();
            ix[0].data[end - 65..end - 1].copy_from_slice(&signature.to_bytes());
            run_with_v(&ix, &accounts, v, REJECTED);
        }
    }
}

/// The key of these schemes never changes. A `Verify` that carries a next
/// key, validly signed, is refused by the verifier: the account keeps the
/// key its address was derived from.
#[test]
fn a_next_key_for_a_key_that_never_changes_is_refused() {
    let refused = [Check::err(ProgramError::InvalidInstructionData)];

    let key = small(3);
    let world = world(&key);
    let next_key = secp256k1_compressed_pubkey(&small(4));
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&SECP256K1, &world.identity)
            },
            NONCE,
        )],
        &[],
        &[],
        None,
        None,
    );
    let ixs = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&SECP256K1, &world.identity)
            },
            &sign(&key, &prehash(&message)),
        )],
        None,
    );
    process_transaction(
        &mollusk(),
        &ixs.iter().collect::<Vec<_>>(),
        &world.accounts,
        &refused,
    );

    let identity = eip191_eth_address(&key);
    let next_key = eip191_eth_address(&small(4));
    let (_, accounts, _) = eip191_advance(&key);
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&EIP191, &identity)
            },
            NONCE,
        )],
        &[],
        &[],
        None,
        None,
    );
    let (signature, recovery): (Signature, _) =
        key.sign_prehash(&eip191_envelope_hash(&message)).unwrap();
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery.to_byte();
    let ixs = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&EIP191, &identity)
            },
            &bytes,
        )],
        None,
    );
    process_transaction(
        &mollusk(),
        &ixs.iter().collect::<Vec<_>>(),
        &accounts,
        &refused,
    );
}
