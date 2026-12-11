//! `fixtures/vectors.json`: one `Advance` signed by every scheme, Ed25519 over
//! a nonce account, with a `Passthrough`, an expiry and the `Verify` of each
//! signer, as reference signers made it. The TypeScript tests
//! rebuild the same bytes from the same file, so the two SDKs cannot drift
//! apart or from the program.
//!
//! Signing is randomized for some schemes, so the file is written once by
//! `regenerate_vectors` and then checked: every byte that follows from the
//! keys is rebuilt and compared, and the transaction is run on the programs.

use crate::common::{at, build_vector_account, RENT};
use crate::rotation::fill;
use ed25519_dalek::{Signer as _, SigningKey};
use fips204::{
    ml_dsa_44,
    traits::{KeyGen, SerDes, Signer as _},
};
use k256::ecdsa::{Signature as Secp256k1Signature, SigningKey as Secp256k1SigningKey};
use mollusk_svm::result::types::TransactionProgramResult;
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as _};
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_winternitz::hazmat;
use vector_core::{
    advance_message, create_advance_instructions, create_passthrough_instruction,
    create_withdraw_subinstruction, ed25519_pubkey, eip191_envelope_hash, eip191_eth_address,
    falcon512_identity, find_system_pda, find_vector_pda, mldsa44_identity,
    secp256k1_compressed_pubkey, signed, signed_nonce, vector_seed, xmss_identity, xmss_next_key,
    AdvanceSigner, PassthroughSigner, Scheme, Signed, ED25519, EIP191, FALCON512,
    FALCON512_SIGNATURE_LEN, MLDSA44, PROGRAM_ID, SECP256K1, WINTERNITZ, XMSS,
};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/vectors.json");
const VALID_UNTIL: u64 = 1_234_567;
const SCHEMES: [Scheme; 7] = [
    ED25519, EIP191, SECP256K1, FALCON512, MLDSA44, WINTERNITZ, XMSS,
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(value: &Value) -> Vec<u8> {
    let s = value.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn address(value: &Value) -> Address {
    value.as_str().unwrap().parse().unwrap()
}

fn instruction_json(instruction: &Instruction) -> Value {
    json!({
        "programId": instruction.program_id.to_string(),
        "keys": instruction.accounts.iter().map(|meta| json!({
            "pubkey": meta.pubkey.to_string(),
            "isSigner": meta.is_signer,
            "isWritable": meta.is_writable,
        })).collect::<Vec<_>>(),
        "data": hex(&instruction.data),
    })
}

/// Everything about one signer that follows from its key and nonce.
struct Signer {
    scheme: Scheme,
    identity: Vec<u8>,
    nonce: [u8; 32],
    next_key: Vec<u8>,
    /// What the fixture holds in place of the identity, where that is too
    /// long to (ML-DSA-44): the public key it is prepared from.
    public_key: Option<Vec<u8>>,
}

impl Signer {
    fn is_ed25519(&self) -> bool {
        self.scheme == ED25519
    }
}

/// The accounts, the `Passthrough` and the nonces every vector shares.
struct Setup {
    /// The fee payer is also the withdrawal's receiver, so the message
    /// covers the flags the runtime gives it.
    fee_payer: Address,
    nonce_account: Address,
    nonce_account_nonce: [u8; 32],
}

impl Setup {
    fn new() -> Self {
        Self {
            fee_payer: Address::new_from_array([0x0f; 32]),
            nonce_account: Address::new_from_array([0x0e; 32]),
            nonce_account_nonce: [0xee; 32],
        }
    }

    fn passthrough(&self, ed25519: &[u8]) -> Instruction {
        create_passthrough_instruction(
            &[PassthroughSigner::vector(&ED25519, ed25519)],
            &[create_withdraw_subinstruction(
                &ED25519,
                ed25519,
                &self.fee_payer,
                1_000,
            )],
        )
    }

    /// Each signer as the advance lists it, with the nonce it signs over:
    /// its own, or for Ed25519 its nonce account's with its own.
    fn advance_signers<'a>(&self, signers: &'a [Signer]) -> Vec<(AdvanceSigner<'a>, [u8; 32])> {
        signers
            .iter()
            .map(|signer| {
                let listed = AdvanceSigner {
                    nonce_account: signer.is_ed25519().then_some(self.nonce_account),
                    next_key: &signer.next_key,
                    ..AdvanceSigner::new(&signer.scheme, &signer.identity)
                };
                let nonce = match signer.is_ed25519() {
                    true => signed_nonce(&self.nonce_account_nonce, &signer.nonce),
                    false => signer.nonce,
                };
                (listed, nonce)
            })
            .collect()
    }

    /// The message of this advance, and of each signer's alone, over its
    /// own nonce.
    fn messages(&self, signers: &[Signer]) -> ([u8; 32], Vec<[u8; 32]>) {
        let post = [self.passthrough(&signers[0].identity)];
        let message = advance_message(
            &self.advance_signers(signers),
            &[],
            &post,
            Some(&self.fee_payer),
            Some(VALID_UNTIL),
        );
        let alone = signers
            .iter()
            .map(|signer| {
                let listed = AdvanceSigner {
                    next_key: &signer.next_key,
                    ..AdvanceSigner::new(&signer.scheme, &signer.identity)
                };
                let signers = [(listed, signer.nonce)];
                advance_message(&signers, &[], &post, Some(&self.fee_payer), None)
            })
            .collect();
        (message, alone)
    }

    fn json(&self, signers: &[Signer], signatures: &[Vec<u8>]) -> Value {
        let (message, alone) = self.messages(signers);
        let listed = self.advance_signers(signers);
        let signed: Vec<Signed> = listed
            .iter()
            .zip(signatures)
            .map(|(&(signer, _), signature)| (signer, &signature[..]))
            .collect();
        // The `Verify` of each signer, in order, then the advance.
        let mut verifies = create_advance_instructions(&message, &signed, Some(VALID_UNTIL));
        let advance = verifies.pop().unwrap();
        json!({
            "validUntil": VALID_UNTIL.to_string(),
            "feePayer": self.fee_payer.to_string(),
            "nonceAccount": self.nonce_account.to_string(),
            "nonceAccountNonce": hex(&self.nonce_account_nonce),
            "verifies": verifies.iter().map(instruction_json).collect::<Vec<_>>(),
            "passthrough": instruction_json(&self.passthrough(&signers[0].identity)),
            "advance": instruction_json(&advance),
            "message": hex(&message),
            "signers": signers.iter().enumerate().map(|(i, signer)| {
                let (vector, bump) = find_vector_pda(&signer.scheme, &signer.identity);
                json!({
                    "verifier": signer.scheme.to_string(),
                    "identity": signer.public_key.is_none().then(|| hex(&signer.identity)),
                    "publicKey": signer.public_key.as_deref().map(hex),
                    "vector": vector.to_string(),
                    "bump": bump,
                    "seed": hex(&vector_seed(&signer.scheme, &signer.identity)),
                    "systemPda": find_system_pda(&vector).0.to_string(),
                    "nonce": hex(&signer.nonce),
                    "nextKey": hex(&signer.next_key),
                    "signedOver": hex(&listed[i].1),
                    "aloneMessage": hex(&alone[i]),
                    "signature": hex(&signatures[i]),
                })
            }).collect::<Vec<_>>(),
        })
    }
}

#[test]
#[ignore = "writes fixtures/vectors.json; run when the format changes"]
fn regenerate_vectors() {
    let ed25519 = SigningKey::from_bytes(&[1; 32]);
    let secp256k1 = Secp256k1SigningKey::from_slice(&[2; 32]).unwrap();
    let eip191 = Secp256k1SigningKey::from_slice(&[3; 32]).unwrap();
    let (falcon_pk, falcon_sk) = falcon512::keypair();
    let (mldsa_pk, mldsa_sk) = ml_dsa_44::KG::try_keygen().unwrap();
    let mut state = 11;
    let winternitz = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let winternitz_next = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let xmss = solana_xmss::hazmat::SecretKey::generate(fill(&mut state)).unwrap();

    let mldsa_pk = mldsa_pk.into_bytes();
    let identities: [Vec<u8>; 7] = [
        ed25519_pubkey(&ed25519).to_vec(),
        eip191_eth_address(&eip191).to_vec(),
        secp256k1_compressed_pubkey(&secp256k1).to_vec(),
        falcon512_identity(falcon_pk.as_bytes().try_into().unwrap())
            .unwrap()
            .to_vec(),
        mldsa44_identity(&mldsa_pk),
        winternitz.verifying_key().to_bytes().to_vec(),
        xmss_identity(&xmss.verifying_key().to_bytes()).to_vec(),
    ];
    let next_keys: [Vec<u8>; 7] = [
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        winternitz_next.verifying_key().to_bytes().to_vec(),
        // XMSS keeps its key: leaf 5 signs, so leaf 6 is next.
        xmss_next_key(&xmss.verifying_key().to_bytes(), 6).to_vec(),
    ];
    let setup = Setup::new();
    let signers: Vec<Signer> = SCHEMES
        .iter()
        .zip(identities)
        .zip(next_keys)
        .enumerate()
        .map(|(i, ((scheme, identity), next_key))| {
            let mldsa = *scheme == MLDSA44;
            Signer {
                scheme: *scheme,
                identity,
                nonce: [0x10 + i as u8; 32],
                next_key,
                public_key: mldsa.then(|| mldsa_pk.to_vec()),
            }
        })
        .collect();

    let (message, _) = setup.messages(&signers);
    let signatures = vec![
        ed25519.sign(&signed(&message)).to_bytes().to_vec(),
        {
            let (signature, recovery) = eip191
                .sign_prehash_recoverable(&eip191_envelope_hash(&message))
                .unwrap();
            [&signature.to_bytes()[..], &[recovery.to_byte()]].concat()
        },
        {
            let signature: Secp256k1Signature =
                k256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(
                    &secp256k1,
                    &crate::common::signed_hash(&message),
                )
                .unwrap();
            signature.to_bytes().to_vec()
        },
        {
            let mut wire = falcon512::detached_sign(&signed(&message), &falcon_sk)
                .as_bytes()
                .to_vec();
            wire.resize(FALCON512_SIGNATURE_LEN, 0);
            wire
        },
        mldsa_sk.try_sign(&signed(&message), &[]).unwrap().to_vec(),
        winternitz
            .sign_at(0, &crate::common::signed_hash(&message), fill(&mut state))
            .unwrap()
            .as_bytes()
            .to_vec(),
        // A leaf past 0, so the leaf field is not all zeros.
        xmss.sign_at(5, &crate::common::signed_hash(&message), fill(&mut state))
            .unwrap()
            .as_bytes()
            .to_vec(),
    ];
    let json = setup.json(&signers, &signatures);
    std::fs::write(FILE, serde_json::to_string_pretty(&json).unwrap() + "\n").unwrap();
}

#[test]
fn vectors_are_what_the_program_and_sdk_compute() {
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(FILE).unwrap()).unwrap();
    assert_eq!(fixture["validUntil"], VALID_UNTIL.to_string());
    let setup = Setup::new();
    assert_eq!(address(&fixture["feePayer"]), setup.fee_payer);
    assert_eq!(address(&fixture["nonceAccount"]), setup.nonce_account);
    assert_eq!(
        unhex(&fixture["nonceAccountNonce"]),
        setup.nonce_account_nonce
    );

    let listed = fixture["signers"].as_array().unwrap();
    assert_eq!(listed.len(), SCHEMES.len());
    let signers: Vec<Signer> = listed
        .iter()
        .zip(SCHEMES)
        .map(|(signer, scheme)| {
            assert_eq!(address(&signer["verifier"]), scheme);
            let public_key = signer["publicKey"]
                .as_str()
                .map(|_| unhex(&signer["publicKey"]));
            Signer {
                scheme,
                identity: match &public_key {
                    Some(public_key) => mldsa44_identity(public_key[..].try_into().unwrap()),
                    None => unhex(&signer["identity"]),
                },
                nonce: unhex(&signer["nonce"]).try_into().unwrap(),
                next_key: unhex(&signer["nextKey"]),
                public_key,
            }
        })
        .collect();
    let signatures: Vec<Vec<u8>> = listed
        .iter()
        .map(|signer| unhex(&signer["signature"]))
        .collect();

    // Every byte that follows from the keys, nonces and signatures.
    assert_eq!(setup.json(&signers, &signatures), fixture);

    // And the programs take it: the transaction lands as the fixture has
    // it, and moves every signer to the message, Ed25519 by its nonce
    // account.
    let passthrough = setup.passthrough(&signers[0].identity);
    let transaction = |signatures: &[Vec<u8>]| {
        let listed = setup.advance_signers(&signers);
        let signed: Vec<Signed> = listed
            .iter()
            .zip(signatures)
            .map(|(&(signer, _), signature)| (signer, &signature[..]))
            .collect();
        let message = setup.messages(&signers).0;
        let mut transaction = create_advance_instructions(&message, &signed, Some(VALID_UNTIL));
        transaction.push(passthrough.clone());
        transaction
    };
    let message = setup.messages(&signers).0;
    let mut accounts: Vec<(Address, Account)> = signers
        .iter()
        .map(|signer| {
            let (vector, _) = find_vector_pda(&signer.scheme, &signer.identity);
            let account = build_vector_account(
                signer.nonce,
                &signer.scheme,
                &signer.identity,
                1_000_000_000,
                &signer.identity,
            );
            (vector, account)
        })
        .collect();
    let nonce_account = Account {
        lamports: RENT,
        data: [
            &setup.nonce_account_nonce[..],
            accounts[0].0.as_ref(),
            &0u64.to_le_bytes(),
        ]
        .concat(),
        owner: PROGRAM_ID,
        ..Account::default()
    };
    accounts.extend([
        (setup.nonce_account, nonce_account),
        (Address::from(message), Account::default()),
        (setup.fee_payer, Account::new(RENT, 0, &Address::default())),
    ]);
    // The last slot it may land in.
    let mut mollusk = at(VALID_UNTIL);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    let run = |signatures: &[Vec<u8>]| {
        mollusk.process_and_validate_transaction_instructions(
            &transaction(signatures),
            &accounts,
            &[],
            Some(&setup.fee_payer),
        )
    };

    let landed = run(&signatures);
    assert_eq!(landed.program_result, TransactionProgramResult::Success);
    let nonce_of = |address: &Address| {
        let (_, account) = landed
            .resulting_accounts
            .iter()
            .find(|(key, _)| key == address)
            .unwrap();
        account.data[..32].to_vec()
    };
    assert_eq!(nonce_of(&setup.nonce_account), message);
    assert_eq!(nonce_of(&accounts[0].0), signers[0].nonce);
    for (vector, _) in &accounts[1..signers.len()] {
        assert_eq!(nonce_of(vector), message);
    }

    // A signature moved to another signer's place does not verify.
    let mut swapped = signatures.clone();
    swapped[2] = signatures[0].clone();
    assert_eq!(
        run(&swapped).program_result,
        TransactionProgramResult::Failure(2, ProgramError::MissingRequiredSignature)
    );
}
