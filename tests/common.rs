//! The harness, with this repository's build of the Vector program and the
//! verifiers it is tested with.

use mollusk_svm::Mollusk;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_vector_sdk::{execute, Approval, Executed, Options, ID as PROGRAM_ID};
pub use solana_vector_testing::*;

use crate::keys::{ED25519, EIP191, FALCON512, MLDSA44, SECP256K1, WINTERNITZ, XMSS};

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

/// [`mollusk`] at `slot`.
pub fn at(slot: u64) -> Mollusk {
    let mut mollusk = mollusk();
    mollusk.warp_to_slot(slot);
    mollusk
}

/// `signers` sign `after`, as it is, behind their advance.
pub fn advance(signers: &mut [Approval], after: &[Instruction]) -> Executed {
    let options = Options {
        after,
        ..Options::default()
    };
    execute(signers, &Address::new_unique(), &[], &options).unwrap()
}
