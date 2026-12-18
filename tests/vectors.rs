//! `fixtures/vectors.json`: two `Advance`s that every scheme signs one of, the
//! first signer over a nonce account, with a `Passthrough`, an expiry and the
//! `Verify` of each signer, as reference signers made it. All seven do not fit
//! one V1 transaction. The TypeScript tests
//! rebuild the same bytes from the same file, so the two SDKs cannot drift
//! apart or from the program.
//!
//! Signing is randomized for some schemes, so the file is written once by
//! `regenerate_vectors` and then checked: every byte that follows from the
//! keys is rebuilt and compared, and the transaction is run on the programs.

use crate::common::{at, build_vector_account, mollusk, stored, with_state_len, RENT};
use crate::keys::{
    any_key, ed25519_pubkey, eip191_envelope_hash, eip191_eth_address, falcon512_identity,
    secp256k1_compressed_pubkey, state_len, winternitz_identity, xmss_identity, ED25519, EIP191,
    FALCON512, FALCON512_SIGNATURE_LEN, MLDSA44, MLDSA44_IDENTITY_LEN, SECP256K1, WINTERNITZ, XMSS,
};
use crate::rotation::fill;
use ed25519_dalek::{Signer as _, SigningKey};
use fips204::{
    ml_dsa_44,
    traits::{KeyGen, SerDes, Signer as _},
};
use k256::ecdsa::{Signature as Secp256k1Signature, SigningKey as Secp256k1SigningKey};
use mollusk_svm::result::types::TransactionProgramResult;
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as _, SecretKey as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_winternitz::hazmat;
use vector_signer::{
    create_withdraw_instruction, find_system_pda, find_vector_pda, prepare, signed,
    Account as Vector, Approval, Options, Prepared, VectorAccount, ID as PROGRAM_ID,
};
use vector_testing::AnyKey;

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/vectors.json");
/// The Falcon-512 key the fixture signs with. `pqcrypto-falcon` draws keys and
/// signatures from the system, so the key is kept here, written once, and a
/// signature in the fixture is kept while what it signs is the same: so the
/// fixture changes only where its format does.
const FALCON512_KEY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fixtures/vectors-falcon512.json"
);
const VALID_UNTIL: u64 = 1_234_567;
const SCHEMES: [Address; 7] = [
    ED25519, EIP191, SECP256K1, FALCON512, MLDSA44, WINTERNITZ, XMSS,
];
/// The schemes of each transaction, by their place in [`SCHEMES`].
const TRANSACTIONS: [&[usize]; 2] = [&[0, 1, 2, 4], &[3, 5, 6]];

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
#[derive(Clone)]
struct Signer {
    verifier: Address,
    identity: Vec<u8>,
    nonce: [u8; 32],
    /// What its `Verify` writes over the start of the identity.
    update: Vec<u8>,
}

impl Signer {
    /// Its account. It holds no key: the signatures come from the fixture,
    /// or the reference signers.
    fn client(&self) -> Vector<AnyKey> {
        let key = any_key(self.verifier, &self.identity);
        Vector::new(match self.verifier == MLDSA44 {
            true => AnyKey {
                identity_len: MLDSA44_IDENTITY_LEN,
                ..key
            },
            false => key,
        })
    }

    fn at(&self) -> Approval {
        self.client().at(self.nonce, self.update.clone())
    }
}

/// The accounts, the `Passthrough` and the nonces every vector shares.
struct Setup {
    /// The fee payer is also the withdrawal's receiver, so the digest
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

    /// The transaction every signer signs, the first over the nonce account:
    /// a withdrawal of the first one's account to the fee payer.
    fn prepare(&self, signers: &[Signer]) -> Prepared {
        let vector = signers[0].client().address();
        let mut approvals: Vec<_> = signers.iter().map(Signer::at).collect();
        approvals[0].nonce_account = Some((self.nonce_account, self.nonce_account_nonce));
        let withdraw = create_withdraw_instruction(&vector, &self.fee_payer, 1_000);
        let options = Options {
            valid_until: Some(VALID_UNTIL),
            ..Options::default()
        };
        prepare(&approvals, &self.fee_payer, &[withdraw], &options).unwrap()
    }

    fn json(&self, signers: &[Signer], signatures: &[Vec<u8>]) -> Value {
        let prepared = self.prepare(signers);
        let digest = prepared.digest;
        // The `Verify` of each signer, in order, then the advance.
        let transaction = prepared.finish(signatures).unwrap();
        let [verifies @ .., advance, passthrough] = &transaction[..] else {
            panic!("an advance and a passthrough");
        };
        // The digest each signer would sign alone, over its own nonce.
        let alone = |signer: &Signer| {
            let options = Options {
                after: std::slice::from_ref(passthrough),
                ..Options::default()
            };
            let prepared = prepare(&[signer.at()], &self.fee_payer, &[], &options);
            prepared.unwrap().digest
        };
        json!({
            "validUntil": VALID_UNTIL.to_string(),
            "feePayer": self.fee_payer.to_string(),
            "nonceAccount": self.nonce_account.to_string(),
            "nonceAccountNonce": hex(&self.nonce_account_nonce),
            "verifies": verifies.iter().map(instruction_json).collect::<Vec<_>>(),
            "passthrough": instruction_json(passthrough),
            "advance": instruction_json(advance),
            "digest": hex(&digest),
            "signers": signers.iter().enumerate().map(|(i, signer)| {
                let (vector, bump) = find_vector_pda(&signer.verifier, &signer.identity);
                json!({
                    "verifier": signer.verifier.to_string(),
                    "identity": hex(&signer.identity),
                    "vector": vector.to_string(),
                    "bump": bump,
                    "seed": hex(&Sha256::digest([signer.verifier.as_ref(), &signer.identity].concat())),
                    "systemPda": find_system_pda(&vector).0.to_string(),
                    "nonce": hex(&signer.nonce),
                    "stateLength": state_len(&signer.verifier),
                    "update": hex(&signer.update),
                    "signedOver": hex(&match i {
                        0 => Sha256::digest([self.nonce_account_nonce, signer.nonce].concat()).into(),
                        _ => signer.nonce,
                    }),
                    "aloneDigest": hex(&alone(signer)),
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
    let (falcon_pk, falcon_sk) = falcon512_key();
    let (mldsa_pk, mldsa_sk) = ml_dsa_44::KG::keygen_from_seed(&[4; 32]);
    let mut state = 11;
    let winternitz = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let winternitz_next = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let xmss = solana_xmss::hazmat::SecretKey::generate(fill(&mut state)).unwrap();

    let mldsa_pk = mldsa_pk.into_bytes();
    let identities: [Vec<u8>; 7] = [
        ed25519_pubkey(&ed25519).to_vec(),
        eip191_eth_address(&eip191).to_vec(),
        secp256k1_compressed_pubkey(&secp256k1).to_vec(),
        falcon512_identity(falcon_pk.as_bytes().try_into().unwrap()).to_vec(),
        mldsa_pk.to_vec(),
        winternitz_identity(&winternitz.verifying_key().to_bytes()).to_vec(),
        xmss_identity(&xmss.verifying_key().to_bytes(), 0).to_vec(),
    ];
    let updates: [Vec<u8>; 7] = [
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        winternitz_identity(&winternitz_next.verifying_key().to_bytes()).to_vec(),
        // XMSS keeps its key: leaf 5 signs, so leaf 6 is the lowest next.
        6u32.to_le_bytes().to_vec(),
    ];
    let setup = Setup::new();
    let signers: Vec<Signer> = SCHEMES
        .iter()
        .zip(identities)
        .zip(updates)
        .enumerate()
        .map(|(i, ((verifier, identity), update))| Signer {
            verifier: *verifier,
            identity,
            nonce: [0x10 + i as u8; 32],
            update,
        })
        .collect();

    let mut sign = |scheme: usize, digest: &[u8; 32]| match scheme {
        0 => ed25519.sign(&signed(digest)).to_bytes().to_vec(),
        1 => {
            let (signature, recovery) = eip191
                .sign_prehash_recoverable(&eip191_envelope_hash(digest))
                .unwrap();
            [&signature.to_bytes()[..], &[recovery.to_byte()]].concat()
        }
        2 => {
            let signature: Secp256k1Signature =
                k256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(
                    &secp256k1,
                    &vector_signer::signed_hash(digest),
                )
                .unwrap();
            signature.to_bytes().to_vec()
        }
        3 => kept_signature(&FALCON512, digest).unwrap_or_else(|| {
            let mut wire = falcon512::detached_sign(&signed(digest), &falcon_sk)
                .as_bytes()
                .to_vec();
            wire.resize(FALCON512_SIGNATURE_LEN, 0);
            wire
        }),
        4 => mldsa_sk
            .try_sign_with_seed(&[5; 32], &signed(digest), &[])
            .unwrap()
            .to_vec(),
        // The key, then the signature.
        5 => [
            &winternitz.verifying_key().to_bytes()[..],
            winternitz
                .sign_at(0, &vector_signer::signed_hash(digest), fill(&mut state))
                .unwrap()
                .as_bytes(),
        ]
        .concat(),
        // At a leaf past 0, so the update is not all zeros.
        _ => xmss
            .sign_at(5, &vector_signer::signed_hash(digest), fill(&mut state))
            .unwrap()
            .as_bytes()
            .to_vec(),
    };
    let json: Vec<Value> = TRANSACTIONS
        .iter()
        .map(|schemes| {
            let signers: Vec<Signer> = schemes.iter().map(|&i| signers[i].clone()).collect();
            let digest = setup.prepare(&signers).digest;
            let signatures: Vec<Vec<u8>> = schemes.iter().map(|&i| sign(i, &digest)).collect();
            setup.json(&signers, &signatures)
        })
        .collect();
    std::fs::write(FILE, serde_json::to_string_pretty(&json).unwrap() + "\n").unwrap();
}

/// The Falcon-512 key in [`FALCON512_KEY`], made and written if there is none.
fn falcon512_key() -> (falcon512::PublicKey, falcon512::SecretKey) {
    if let Ok(file) = std::fs::read_to_string(FALCON512_KEY) {
        let key: Value = serde_json::from_str(&file).unwrap();
        return (
            falcon512::PublicKey::from_bytes(&unhex(&key["publicKey"])).unwrap(),
            falcon512::SecretKey::from_bytes(&unhex(&key["secretKey"])).unwrap(),
        );
    }
    let (public, secret) = falcon512::keypair();
    let key = json!({
        "about": "The Falcon-512 key fixtures/vectors.json signs with: a test key, for the fixture only.",
        "publicKey": hex(public.as_bytes()),
        "secretKey": hex(secret.as_bytes()),
    });
    std::fs::write(
        FALCON512_KEY,
        serde_json::to_string_pretty(&key).unwrap() + "\n",
    )
    .unwrap();
    (public, secret)
}

/// The signature of `verifier`'s signer over `digest` in the fixture as it is,
/// if it has one.
fn kept_signature(verifier: &Address, digest: &[u8; 32]) -> Option<Vec<u8>> {
    let fixtures: Value = serde_json::from_str(&std::fs::read_to_string(FILE).ok()?).ok()?;
    fixtures
        .as_array()?
        .iter()
        .filter(|fixture| fixture["digest"] == hex(digest))
        .flat_map(|fixture| fixture["signers"].as_array().unwrap())
        .find(|signer| address(&signer["verifier"]) == *verifier)
        .map(|signer| unhex(&signer["signature"]))
}

#[test]
fn vectors_are_what_the_program_and_sdk_compute() {
    let fixtures: Value = serde_json::from_str(&std::fs::read_to_string(FILE).unwrap()).unwrap();
    let fixtures = fixtures.as_array().unwrap();
    assert_eq!(fixtures.len(), TRANSACTIONS.len());
    for (fixture, schemes) in fixtures.iter().zip(TRANSACTIONS) {
        let schemes: Vec<Address> = schemes.iter().map(|&i| SCHEMES[i]).collect();
        check(fixture, &schemes);
    }
}

/// `fixture`, one transaction signed by `schemes`, is what the SDK builds and
/// the programs take.
fn check(fixture: &Value, schemes: &[Address]) {
    assert_eq!(fixture["validUntil"], VALID_UNTIL.to_string());
    let setup = Setup::new();
    assert_eq!(address(&fixture["feePayer"]), setup.fee_payer);
    assert_eq!(address(&fixture["nonceAccount"]), setup.nonce_account);
    assert_eq!(
        unhex(&fixture["nonceAccountNonce"]),
        setup.nonce_account_nonce
    );

    let listed = fixture["signers"].as_array().unwrap();
    assert_eq!(listed.len(), schemes.len());
    let signers: Vec<Signer> = listed
        .iter()
        .zip(schemes)
        .map(|(signer, &verifier)| {
            assert_eq!(address(&signer["verifier"]), verifier);
            Signer {
                verifier,
                identity: unhex(&signer["identity"]),
                nonce: unhex(&signer["nonce"]).try_into().unwrap(),
                update: unhex(&signer["update"]),
            }
        })
        .collect();
    let signatures: Vec<Vec<u8>> = listed
        .iter()
        .map(|signer| unhex(&signer["signature"]))
        .collect();

    // Every byte that follows from the keys, nonces and signatures.
    assert_eq!(setup.json(&signers, &signatures), *fixture);

    // And the programs take it: the transaction lands as the fixture has
    // it, and moves every signer to the digest, Ed25519 by its nonce
    // account.
    let prepared = setup.prepare(&signers);
    let digest = prepared.digest;
    let mut accounts: Vec<(Address, Account)> = signers
        .iter()
        .map(|signer| {
            let (vector, _) = find_vector_pda(&signer.verifier, &signer.identity);
            let account = build_vector_account(
                signer.nonce,
                &signer.verifier,
                &signer.identity,
                1_000_000_000,
                &stored(mollusk(), &signer.client()),
            );
            (vector, with_state_len(account, state_len(&signer.verifier)))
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
        (Address::from(digest), Account::default()),
    ]);
    accounts.extend([(setup.fee_payer, Account::new(RENT, 0, &Address::default()))]);
    // The last slot it may land in.
    let mut mollusk = at(VALID_UNTIL);
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    let run = |signatures: &[Vec<u8>]| {
        mollusk.process_and_validate_transaction_instructions(
            &prepared.clone().finish(signatures).unwrap(),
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
    assert_eq!(nonce_of(&setup.nonce_account), digest);
    assert_eq!(nonce_of(&accounts[0].0), signers[0].nonce);
    for (vector, _) in &accounts[1..signers.len()] {
        assert_eq!(nonce_of(vector), digest);
    }
    // And each identity starts with its update.
    for (signer, (vector, _)) in signers.iter().zip(&accounts) {
        let (_, account) = landed
            .resulting_accounts
            .iter()
            .find(|(key, _)| key == vector)
            .unwrap();
        assert!(account.data[VectorAccount::HEADER_LEN..].starts_with(&signer.update));
    }

    // A signature moved to the place of another of its length does not
    // verify there.
    let same_len = (1..signatures.len()).find(|&i| signatures[i].len() == signatures[0].len());
    if let Some(i) = same_len {
        let mut swapped = signatures.clone();
        swapped[i] = signatures[0].clone();
        assert_eq!(
            run(&swapped).program_result,
            TransactionProgramResult::Failure(i, ProgramError::MissingRequiredSignature)
        );
    }
}
