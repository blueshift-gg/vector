//! The harness, with this repository's build of the Vector program and the
//! verifiers it is tested with.

use mollusk_svm::Mollusk;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_vector_sdk::{sign_advance_instructions, AdvanceSigner, ID as PROGRAM_ID};
pub use solana_vector_testing::*;

use crate::keys::{
    ed25519_pubkey, sign_message_ed25519, ED25519, EIP191, FALCON512, MLDSA44,
    MLDSA44_IDENTITY_LEN, SECP256K1, WINTERNITZ, XMSS,
};

/// Each verifier, and the build of it that these tests run.
const VERIFIERS: [(Address, &str); 7] = [
    (ED25519, "verifiers/ed25519"),
    (MLDSA44, "verifiers/mldsa44"),
    (FALCON512, "verifiers/falcon512"),
    (SECP256K1, "verifiers/secp256k1"),
    (EIP191, "verifiers/eip191"),
    (WINTERNITZ, "verifiers/winternitz"),
    (XMSS, "verifiers/xmss"),
];

/// A fresh Mollusk with the Vector program, as built, and each verifier.
pub fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&PROGRAM_ID, "../target/deploy/vector");
    for (verifier, elf) in VERIFIERS {
        mollusk.add_program(&verifier, elf);
    }
    mollusk
}

/// What the account created with `identity` holds after its header.
pub fn stored(verifier: &Address, identity: &[u8]) -> Vec<u8> {
    let len = match *verifier == MLDSA44 {
        true => MLDSA44_IDENTITY_LEN,
        false => identity.len(),
    };
    solana_vector_testing::stored(mollusk(), verifier, identity, len)
}

/// [`mollusk`] at `slot`.
pub fn at(slot: u64) -> Mollusk {
    let mut mollusk = mollusk();
    mollusk.warp_to_slot(slot);
    mollusk
}

/// A signed advance of an Ed25519 key's account: `[Verify, Advance]`.
pub fn sign_ed25519_advance(
    key: &ed25519_dalek::SigningKey,
    nonce: &[u8; 32],
    pre: &[Instruction],
    post: &[Instruction],
    fee_payer: Option<&Address>,
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let identity = ed25519_pubkey(key);
    sign_advance_instructions(
        AdvanceSigner::new(&ED25519, &identity),
        nonce,
        |message| sign_message_ed25519(key, message),
        pre,
        post,
        fee_payer,
        valid_until,
    )
}
