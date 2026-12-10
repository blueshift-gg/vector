//! Offline verification of the verifiers' schemes: sign → verify round
//! trips, and on-chain-acceptance parity for malleated (high-S) secp256k1
//! signatures.

use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use vector_adapter::{
    eip191_identity, secp256k1_compressed_pubkey, secp256k1_eip191_eth_address, secp256k1_identity,
    sign_advance_instruction_secp256k1_ecdsa, sign_advance_instruction_secp256k1_eip191, EIP191,
    SECP256K1,
};
use vector_core::{verify_advance_signature, AdvanceSigner, SYSTEM_PROGRAM_ID};

const NONCE: [u8; 32] = [0x01; 32];

/// Deterministic pre/post instructions: the advance sits at index 1, so
/// every round trip below also exercises the non-zero sysvar index footer
/// (a zeroed footer only matches an advance at index 0). Byte-identical to
/// `fixedIxLists` in `sdk/ts/test/verify.test.ts`.
fn fixed_ix_lists() -> (Vec<Instruction>, Vec<Instruction>) {
    let pre = Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(Address::new_from_array([0x11; 32]), true),
            AccountMeta::new_readonly(Address::new_from_array([0x22; 32]), false),
        ],
        data: vec![1, 2, 3, 4],
    };
    let post = Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(Address::new_from_array([0x33; 32]), false),
            AccountMeta::new_readonly(Address::new_from_array([0x44; 32]), false),
        ],
        data: vec![9, 9],
    };
    (vec![pre], vec![post])
}

/// Wire signature carried in an `advance` ix: data after the discriminator.
fn signature_of(advance_ix: &Instruction) -> &[u8] {
    &advance_ix.data[9..]
}

fn malleate_high_s(sig: &k256::ecdsa::Signature) -> k256::ecdsa::Signature {
    use k256::elliptic_curve::scalar::IsHigh;
    assert!(!bool::from(sig.s().is_high()), "k256 signs low-S");
    k256::ecdsa::Signature::from_scalars(*sig.r(), -*sig.s().as_ref()).unwrap()
}

#[test]
fn secp256k1_round_trip_and_high_s_twin() {
    let key = Secp256k1SigningKey::from_slice(&[0x42; 32]).unwrap();
    let pubkey = secp256k1_identity(&secp256k1_compressed_pubkey(&key));
    let (pre, post) = fixed_ix_lists();

    let advance = sign_advance_instruction_secp256k1_ecdsa(&key, &NONCE, &pre, &post, None);
    let wire = signature_of(&advance);
    verify_advance_signature(
        AdvanceSigner::new(&SECP256K1, &pubkey),
        &NONCE,
        &pre,
        &post,
        None,
        wire,
    )
    .expect("round trip must verify");

    // An adapter signature is `digest || signature`.
    let (digest, signature) = wire.split_at(32);
    let high_s = malleate_high_s(&k256::ecdsa::Signature::from_slice(signature).unwrap());
    verify_advance_signature(
        AdvanceSigner::new(&SECP256K1, &pubkey),
        &NONCE,
        &pre,
        &post,
        None,
        &[digest, &high_s.to_bytes()].concat(),
    )
    .expect("high-S twin must verify offline, matching on-chain acceptance");
}

#[test]
fn eip191_round_trip_high_s_twin_and_legacy_v() {
    let key = Secp256k1SigningKey::from_slice(&[0x43; 32]).unwrap();
    let eth_address = eip191_identity(&secp256k1_eip191_eth_address(&key));
    let (pre, post) = fixed_ix_lists();

    let advance = sign_advance_instruction_secp256k1_eip191(&key, &NONCE, &pre, &post, None);
    let wire = signature_of(&advance);
    verify_advance_signature(
        AdvanceSigner::new(&EIP191, &eth_address),
        &NONCE,
        &pre,
        &post,
        None,
        wire,
    )
    .expect("round trip must verify");

    // High-S twin: the recovery id's parity bit flips with the negated s,
    // recovering the same key — exactly what `sol_secp256k1_recover` does
    // on-chain.
    let (digest, signature) = wire.split_at(32);
    let low_s = k256::ecdsa::Signature::from_slice(&signature[..64]).unwrap();
    let mut malleated = [digest, &malleate_high_s(&low_s).to_bytes()].concat();
    malleated.push(signature[64] ^ 1);
    verify_advance_signature(
        AdvanceSigner::new(&EIP191, &eth_address),
        &NONCE,
        &pre,
        &post,
        None,
        &malleated,
    )
    .expect("high-S eip191 twin must verify offline, matching on-chain acceptance");

    // The 27/28 recovery byte wallets emit is the same signature: the
    // program takes `v % 27`.
    let mut legacy = wire.to_vec();
    legacy[32 + 64] += 27;
    verify_advance_signature(
        AdvanceSigner::new(&EIP191, &eth_address),
        &NONCE,
        &pre,
        &post,
        None,
        &legacy,
    )
    .expect("a wallet's v must verify");
}
