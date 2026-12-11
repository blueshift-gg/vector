//! Offline verification of the verifiers' schemes: sign → verify round
//! trips, tamper detection, several signers, nonce accounts, expiry,
//! on-chain-acceptance parity for malleated (high-S) secp256k1 signatures,
//! and the cross-language digest pins shared with
//! `sdk/ts/test/verify.test.ts`.

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use vector_core::{
    advance_vector_digest, create_advance_instructions, ed25519_pubkey,
    secp256k1_compressed_pubkey, secp256k1_eip191_eth_address, sign_advance_instructions_ed25519,
    sign_advance_instructions_secp256k1_ecdsa, sign_advance_instructions_secp256k1_eip191, signed,
    verify_advance, AdvanceEntry, AdvanceSigner, SignerNonce, VerifyError, ED25519, EIP191,
    SECP256K1, SYSTEM_PROGRAM_ID,
};

const NONCE: [u8; 32] = [0x01; 32];

/// Deterministic pre/post instructions: the advance sits at index 2, after
/// its `Verify`, so every round trip below also exercises the non-zero
/// sysvar index footer (a zeroed footer only matches an advance at index 0). Byte-identical to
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

/// The signature a signed advance carries: in its `Verify`, after the byte
/// that says the key stays.
fn signature_of(advance_ixs: &[Instruction]) -> &[u8] {
    &advance_ixs[0].data[1..]
}

fn malleate_high_s(sig: &k256::ecdsa::Signature) -> k256::ecdsa::Signature {
    use k256::elliptic_curve::scalar::IsHigh;
    assert!(!bool::from(sig.s().is_high()), "k256 signs low-S");
    k256::ecdsa::Signature::from_scalars(*sig.r(), -*sig.s().as_ref()).unwrap()
}

#[test]
fn secp256k1_round_trip_and_high_s_twin() {
    let key = Secp256k1SigningKey::from_slice(&[0x42; 32]).unwrap();
    let pubkey = secp256k1_compressed_pubkey(&key);
    let (pre, post) = fixed_ix_lists();

    let advance = sign_advance_instructions_secp256k1_ecdsa(&key, &NONCE, &pre, &post, None, None);
    let wire = signature_of(&advance);
    verify_advance(
        None,
        &[AdvanceEntry::new(
            AdvanceSigner::new(&SECP256K1, &pubkey),
            SignerNonce::Vector(NONCE),
            wire,
        )],
        &pre,
        &post,
        None,
        None,
    )
    .map(|digests| digests[0])
    .expect("round trip must verify");

    let high_s = malleate_high_s(&k256::ecdsa::Signature::from_slice(wire).unwrap());
    verify_advance(
        None,
        &[AdvanceEntry::new(
            AdvanceSigner::new(&SECP256K1, &pubkey),
            SignerNonce::Vector(NONCE),
            &high_s.to_bytes(),
        )],
        &pre,
        &post,
        None,
        None,
    )
    .map(|digests| digests[0])
    .expect("high-S twin must verify offline, matching on-chain acceptance");
}

#[test]
fn eip191_round_trip_high_s_twin_and_legacy_v() {
    let key = Secp256k1SigningKey::from_slice(&[0x43; 32]).unwrap();
    let eth_address = secp256k1_eip191_eth_address(&key);
    let (pre, post) = fixed_ix_lists();

    let advance = sign_advance_instructions_secp256k1_eip191(&key, &NONCE, &pre, &post, None, None);
    let wire = signature_of(&advance);
    verify_advance(
        None,
        &[AdvanceEntry::new(
            AdvanceSigner::new(&EIP191, &eth_address),
            SignerNonce::Vector(NONCE),
            wire,
        )],
        &pre,
        &post,
        None,
        None,
    )
    .map(|digests| digests[0])
    .expect("round trip must verify");

    // High-S twin: the recovery id's parity bit flips with the negated s,
    // recovering the same key — exactly what `sol_secp256k1_recover` does
    // on-chain.
    let low_s = k256::ecdsa::Signature::from_slice(&wire[..64]).unwrap();
    let mut malleated = malleate_high_s(&low_s).to_bytes().to_vec();
    malleated.push(wire[64] ^ 1);
    verify_advance(
        None,
        &[AdvanceEntry::new(
            AdvanceSigner::new(&EIP191, &eth_address),
            SignerNonce::Vector(NONCE),
            &malleated,
        )],
        &pre,
        &post,
        None,
        None,
    )
    .map(|digests| digests[0])
    .expect("high-S eip191 twin must verify offline, matching on-chain acceptance");

    // The 27/28 recovery byte wallets emit is the same signature: 27..=30
    // is 0..=3.
    let mut legacy = wire.to_vec();
    legacy[64] += 27;
    verify_advance(
        None,
        &[AdvanceEntry::new(
            AdvanceSigner::new(&EIP191, &eth_address),
            SignerNonce::Vector(NONCE),
            &legacy,
        )],
        &pre,
        &post,
        None,
        None,
    )
    .map(|digests| digests[0])
    .expect("a wallet's v must verify");
}

// ---------------------------------------------------------------------------
// Sign → verify round trips (advance NOT at index 0 — footer regression)
// ---------------------------------------------------------------------------

#[test]
fn ed25519_round_trip() {
    let key = Ed25519SigningKey::from_bytes(&[0x42; 32]);
    let pubkey = ed25519_pubkey(&key);
    let (pre, post) = fixed_ix_lists();

    let advance = sign_advance_instructions_ed25519(&key, &NONCE, &pre, &post, None, None);
    let digest = verify_advance(
        None,
        &[AdvanceEntry::new(
            AdvanceSigner::new(&ED25519, &pubkey),
            SignerNonce::Vector(NONCE),
            signature_of(&advance),
        )],
        &pre,
        &post,
        None,
        None,
    )
    .map(|digests| digests[0])
    .expect("round trip must verify");

    let (_, expected) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&ED25519, &pubkey),
        &NONCE,
        &pre,
        &post,
        None,
    );
    assert_eq!(digest, expected, "returned digest is the next nonce");
}

#[test]
fn tampering_any_committed_byte_fails_verification() {
    let key = Ed25519SigningKey::from_bytes(&[0x42; 32]);
    let pubkey = ed25519_pubkey(&key);
    let (pre, post) = fixed_ix_lists();
    let advance = sign_advance_instructions_ed25519(&key, &NONCE, &pre, &post, None, None);
    let sig = signature_of(&advance);
    let verify =
        |pubkey: &[u8; 32], nonce: &[u8; 32], pre: &[Instruction], post: &[Instruction]| {
            verify_advance(
                None,
                &[AdvanceEntry::new(
                    AdvanceSigner::new(&ED25519, pubkey),
                    SignerNonce::Vector(*nonce),
                    sig,
                )],
                pre,
                post,
                None,
                None,
            )
            .map(|digests| digests[0])
        };

    // Instruction data.
    let mut tampered = pre.clone();
    tampered[0].data[0] ^= 0x01;
    assert!(verify(&pubkey, &NONCE, &tampered, &post).is_err());

    // Account pubkey.
    let mut tampered = post.clone();
    tampered[0].accounts[0].pubkey = Address::new_from_array([0x55; 32]);
    assert!(verify(&pubkey, &NONCE, &pre, &tampered).is_err());

    // Nonce.
    let mut bad_nonce = NONCE;
    bad_nonce[31] ^= 0x01;
    assert!(verify(&pubkey, &bad_nonce, &pre, &post).is_err());

    // Identity (a different — still valid — pubkey).
    let other = ed25519_pubkey(&Ed25519SigningKey::from_bytes(&[0x43; 32]));
    assert!(verify(&other, &NONCE, &pre, &post).is_err());
}

// ---------------------------------------------------------------------------
// Cross-language digest pin
// ---------------------------------------------------------------------------

/// Digest of the deterministic layout in `fixed_ix_lists` (ed25519 identity
/// from seed 0x42·32, nonce 0x01·32, no fee payer, the `Verify` at index 1
/// and the advance at index 2).
/// `sdk/ts/test/verify.test.ts` pins the SAME constant — if either
/// implementation drifts (hashing, sysvar serialization, flag promotion,
/// index footer), its half of the pin breaks.
const PINNED_DIGEST_HEX: &str = "2a84d5a61a29a78c4d8ecd15856a818d99761017745410d72b05a9a209a5a9cc";

#[test]
fn digest_matches_the_cross_language_pin() {
    let key = Ed25519SigningKey::from_bytes(&[0x42; 32]);
    let pubkey = ed25519_pubkey(&key);
    let (pre, post) = fixed_ix_lists();

    let (_, digest) = advance_vector_digest(
        None,
        &AdvanceSigner::new(&ED25519, &pubkey),
        &NONCE,
        &pre,
        &post,
        None,
    );
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, PINNED_DIGEST_HEX);

    // And the pinned digest is exactly what a signer commits to.
    let advance = sign_advance_instructions_ed25519(&key, &NONCE, &pre, &post, None, None);
    let verified = verify_advance(
        None,
        &[AdvanceEntry::new(
            AdvanceSigner::new(&ED25519, &pubkey),
            SignerNonce::Vector(NONCE),
            signature_of(&advance),
        )],
        &pre,
        &post,
        None,
        None,
    )
    .map(|digests| digests[0])
    .unwrap();
    assert_eq!(verified, digest);
}

// ---------------------------------------------------------------------------
// Revocation (inert advance)
// ---------------------------------------------------------------------------

/// Revocation digest for (ed25519 identity from seed 0x42·32, nonce
/// 0x01·32): an inert advance, empty pre/post, no fee payer.
/// `sdk/ts/test/verify.test.ts` pins the SAME constant — if either
/// implementation drifts, its half of the pin breaks.
const PINNED_REVOCATION_DIGEST_HEX: &str =
    "ff993fc05330f763351e888d9ad39922d824a780b3291ee9da59881eae5379db";

#[test]
fn revocation_round_trip_and_cross_language_pin() {
    let key = Ed25519SigningKey::from_bytes(&[0x42; 32]);
    let pubkey = ed25519_pubkey(&key);

    // A revocation is just an advance with empty pre/post, so it verifies
    // through the ordinary advance verifier with empty slices.
    let revocation = sign_advance_instructions_ed25519(&key, &NONCE, &[], &[], None, None);
    let digest = verify_advance(
        None,
        &[AdvanceEntry::new(
            AdvanceSigner::new(&ED25519, &pubkey),
            SignerNonce::Vector(NONCE),
            signature_of(&revocation),
        )],
        &[],
        &[],
        None,
        None,
    )
    .map(|digests| digests[0])
    .expect("revocation round trip must verify");

    assert_eq!(
        digest,
        advance_vector_digest(
            None,
            &AdvanceSigner::new(&ED25519, &pubkey),
            &NONCE,
            &[],
            &[],
            None
        )
        .1
    );
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, PINNED_REVOCATION_DIGEST_HEX);
}

// ---------------------------------------------------------------------------
// Several signers, nonce accounts, expiry
// ---------------------------------------------------------------------------

mod multi {
    use super::*;
    use vector_core::{
        advance_message, find_vector_pda, signed_nonce, signer_digest, verify_advance,
        AdvanceEntry, SignerNonce,
    };

    const VECTOR_NONCE: [u8; 32] = [0x07; 32];
    const NONCE_ACCOUNT_NONCE: [u8; 32] = [0x08; 32];

    struct Two {
        alice: Ed25519SigningKey,
        alice_id: [u8; 32],
        bob: Ed25519SigningKey,
        bob_id: [u8; 32],
        nonce_account: Address,
        pre: Vec<Instruction>,
        post: Vec<Instruction>,
    }

    impl Two {
        fn new() -> Self {
            let alice = Ed25519SigningKey::from_bytes(&[0x42; 32]);
            let bob = Ed25519SigningKey::from_bytes(&[0x24; 32]);
            let (pre, post) = fixed_ix_lists();
            Self {
                alice_id: ed25519_pubkey(&alice),
                bob_id: ed25519_pubkey(&bob),
                alice,
                bob,
                nonce_account: Address::new_from_array([0x55; 32]),
                pre,
                post,
            }
        }

        /// Alice over her own nonce, Bob over a nonce account (if `listed`),
        /// all good through `valid_until`: the signers and signatures.
        fn sign(
            &self,
            listed: bool,
            valid_until: Option<u64>,
        ) -> (Vec<AdvanceSigner<'_>>, Vec<Vec<u8>>) {
            let signers = vec![
                AdvanceSigner::new(&ED25519, &self.alice_id),
                AdvanceSigner {
                    nonce_account: listed.then_some(self.nonce_account),
                    ..AdvanceSigner::new(&ED25519, &self.bob_id)
                },
            ];
            let message = advance_message(valid_until, &signers, &self.pre, &self.post, None);
            let alice_digest = signer_digest(
                &message,
                &VECTOR_NONCE,
                &find_vector_pda(&ED25519, &self.alice_id).0,
                &[],
            );
            let bob_nonce = if listed {
                signed_nonce(&NONCE_ACCOUNT_NONCE, &VECTOR_NONCE)
            } else {
                VECTOR_NONCE
            };
            let bob_digest = signer_digest(
                &message,
                &bob_nonce,
                &find_vector_pda(&ED25519, &self.bob_id).0,
                &[],
            );
            use ed25519_dalek::Signer;
            let alice = self.alice.sign(&signed(&alice_digest)).to_bytes().to_vec();
            let bob = self.bob.sign(&signed(&bob_digest)).to_bytes().to_vec();
            (signers, vec![alice, bob])
        }

        fn entries<'a>(
            &self,
            signers: &[AdvanceSigner<'a>],
            signatures: &'a [Vec<u8>],
            bob_nonce: SignerNonce,
        ) -> Vec<AdvanceEntry<'a>> {
            vec![
                AdvanceEntry::new(
                    signers[0],
                    SignerNonce::Vector(VECTOR_NONCE),
                    &signatures[0],
                ),
                AdvanceEntry::new(signers[1], bob_nonce, &signatures[1]),
            ]
        }
    }

    #[test]
    fn two_signers_verify_over_one_message() {
        let two = Two::new();
        let (signers, signatures) = two.sign(false, None);
        let entries = two.entries(&signers, &signatures, SignerNonce::Vector(VECTOR_NONCE));

        let digests = verify_advance(None, &entries, &two.pre, &two.post, None, None).unwrap();
        assert_eq!(digests.len(), 2);
        assert_ne!(digests[0], digests[1]);

        // What the transaction carries agrees with what is checked: a
        // `Verify` for each signer, on its account and the message, with
        // its signature, then the advance.
        let message = advance_message(None, &signers, &two.pre, &two.post, None);
        let signed: Vec<_> = signers
            .iter()
            .zip(&signatures)
            .map(|(&signer, signature)| (signer, &signature[..]))
            .collect();
        let [alice, bob, advance] = &create_advance_instructions(None, &message, &signed)[..]
        else {
            panic!("two verifies and the advance");
        };
        assert_eq!(advance.accounts.len(), 3);
        for (verify, (account, signature)) in [alice, bob]
            .iter()
            .zip(advance.accounts.iter().zip(&signatures))
        {
            let accounts: Vec<_> = verify.accounts.iter().map(|meta| meta.pubkey).collect();
            assert_eq!(accounts, [account.pubkey, Address::from(message)]);
            assert_eq!(verify.data, [&[0], &signature[..]].concat());
        }

        // Each signature is good for its own signer only.
        let swapped = [signatures[1].clone(), signatures[0].clone()];
        let wrong = two.entries(&signers, &swapped, SignerNonce::Vector(VECTOR_NONCE));
        assert!(verify_advance(None, &wrong, &two.pre, &two.post, None, None).is_err());

        // And each covers the whole transaction, so the other's too: change
        // what follows the advance and both fail.
        let mut post = two.post.clone();
        post[0].data.push(0);
        assert_eq!(
            verify_advance(None, &entries, &two.pre, &post, None, None),
            Err(VerifyError::SignatureInvalid)
        );
        // The second alone fails when only it was signed over another nonce.
        let mut entries = entries;
        entries[1].nonce = SignerNonce::Vector([0x09; 32]);
        assert_eq!(
            verify_advance(None, &entries, &two.pre, &two.post, None, None),
            Err(VerifyError::SignatureInvalid)
        );
    }

    #[test]
    fn a_signature_over_a_nonce_account_verifies_with_both_nonces() {
        let two = Two::new();
        let (signers, signatures) = two.sign(true, None);
        let account = SignerNonce::Account {
            account: NONCE_ACCOUNT_NONCE,
            vector: VECTOR_NONCE,
        };

        let entries = two.entries(&signers, &signatures, account);
        let digests = verify_advance(None, &entries, &two.pre, &two.post, None, None).unwrap();
        assert_eq!(digests.len(), 2);

        // Moving the vector's own nonce cancels the nonce account's signatures.
        let moved = SignerNonce::Account {
            account: NONCE_ACCOUNT_NONCE,
            vector: [0x99; 32],
        };
        let entries = two.entries(&signers, &signatures, moved);
        assert_eq!(
            verify_advance(None, &entries, &two.pre, &two.post, None, None),
            Err(VerifyError::SignatureInvalid)
        );

        // A listed nonce account and a bare vector nonce do not go together.
        let entries = two.entries(&signers, &signatures, SignerNonce::Vector(VECTOR_NONCE));
        assert_eq!(
            verify_advance(None, &entries, &two.pre, &two.post, None, None),
            Err(VerifyError::NonceMismatch)
        );
    }

    #[test]
    fn a_transaction_expires_after_its_valid_until() {
        let two = Two::new();
        let (signers, signatures) = two.sign(false, Some(5));
        let entries = two.entries(&signers, &signatures, SignerNonce::Vector(VECTOR_NONCE));

        for slot in [None, Some(4), Some(5)] {
            verify_advance(Some(5), &entries, &two.pre, &two.post, None, slot).unwrap();
        }
        assert_eq!(
            verify_advance(Some(5), &entries, &two.pre, &two.post, None, Some(6)),
            Err(VerifyError::Expired)
        );

        // A later `valid_until` than was signed is no one's signature: the
        // message covers it, so both signatures fail, not only one.
        assert_eq!(
            verify_advance(Some(100), &entries, &two.pre, &two.post, None, Some(6)),
            Err(VerifyError::SignatureInvalid)
        );
        let mut alone = entries.clone();
        alone.truncate(1);
        assert_eq!(
            verify_advance(Some(100), &alone, &two.pre, &two.post, None, Some(6)),
            Err(VerifyError::SignatureInvalid)
        );
    }
}
