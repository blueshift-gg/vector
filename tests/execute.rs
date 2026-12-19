//! `execute`, the client's one call: it builds the whole transaction, in
//! order, for any signers.

use std::cell::RefCell;

use crate::keys::Owner;
use ed25519_dalek::SigningKey;
use mollusk_svm::{program::keyed_account_for_system_program, result::Check, Mollusk};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_sdk_ids::{
    address_lookup_table, bpf_loader, bpf_loader_deprecated, bpf_loader_upgradeable,
    compute_budget, config, ed25519_program, feature, loader_v4, native_loader, secp256k1_program,
    secp256r1_program, stake, system_program, sysvar, vote, zk_elgamal_proof_program,
    zk_token_proof_program,
};
use solana_system_interface::instruction::transfer;
use vector_signer::{create_withdraw_instruction, execute, prepare, Approval, Options, Signing};
use vector_testing::{outer_signer, AnyKey};

use crate::common::{build_vector_account, mollusk, process_transaction, NONCE};
use crate::keys::{ed25519, ed25519_pubkey, ED25519};

const FUNDS: u64 = 10_000_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// The vector account of `key` at `NONCE`, and its system account.
fn accounts(key: &SigningKey) -> [(Address, Account); 2] {
    let (signer, identity) = (ed25519(key), ed25519_pubkey(key));
    let vector = build_vector_account(NONCE, &ED25519, &identity, FUNDS, &identity);
    [
        (signer.account.address(), vector),
        (
            signer.account.system_address(),
            Account::new(FUNDS, 0, &Address::default()),
        ),
    ]
}

fn send(
    mollusk: &Mollusk,
    instructions: &[Instruction],
    accounts: &[(Address, Account)],
    checks: &[Check],
) -> Vec<(Address, Account)> {
    process_transaction(mollusk, instructions, accounts, checks).resulting_accounts
}

/// Two accounts act in one transaction, one of them also as its system
/// account, beside instructions that neither signs. The nonce it returns is
/// the one that the next transaction, signed before this one lands, needs.
#[test]
fn accounts_act_by_either_address_and_in_a_chain() {
    let mollusk = mollusk();
    let (mut one, mut two) = (ed25519(&key(1)), ed25519(&key(2)));
    let (payer, receiver) = (outer_signer(), Address::new_unique());
    let instructions = [
        create_withdraw_instruction(&one.account.address(), &receiver, 1_000_000),
        transfer(&one.account.system_address(), &receiver, 2_000_000),
        create_withdraw_instruction(&two.account.address(), &receiver, 4_000_000),
    ];
    let mut world = [accounts(&key(1)), accounts(&key(2))].concat();
    world.extend([
        (payer, Account::new(FUNDS, 0, &Address::default())),
        (receiver, Account::new(FUNDS, 0, &Address::default())),
        keyed_account_for_system_program(),
    ]);

    let first = execute(
        &mut [one.at(NONCE), two.at(NONCE)],
        &payer,
        &instructions,
        &Options {
            before: &[transfer(&payer, &receiver, 8_000_000)],
            after: &[transfer(&payer, &receiver, 16_000_000)],
            valid_until: Some(u64::MAX - 1),
        },
    )
    .unwrap();
    let second = execute(
        &mut [two.at(first.digest)],
        &payer,
        &instructions[2..],
        &Options::default(),
    )
    .unwrap();

    let landed = |lamports| {
        [
            Check::success(),
            Check::account(&receiver).lamports(FUNDS + lamports).build(),
        ]
    };
    let world = send(&mollusk, &first.instructions, &world, &landed(31_000_000));
    send(&mollusk, &second.instructions, &world, &landed(35_000_000));
}

/// With nothing to run it only moves the nonce.
#[test]
fn nothing_to_run_moves_the_nonce() {
    let mut one = ed25519(&key(1));
    let world = accounts(&key(1));
    let cancel = execute(
        &mut [one.at(NONCE)],
        &outer_signer(),
        &[],
        &Options::default(),
    )
    .unwrap();
    assert_eq!(cancel.instructions.len(), 2);
    let world = send(
        &mollusk(),
        &cancel.instructions,
        &world,
        &[Check::success()],
    );
    assert_eq!(world[0].1.data[..32], cancel.digest);
}

/// A one-time key is spent by signing. A key that rotates signs after every
/// other signer, and not at all if one refuses, signs at another length, or
/// the transaction can't be built or sent.
#[test]
fn a_one_time_key_is_not_spent_on_a_transaction_that_fails_to_build() {
    let asked = RefCell::new(vec![]);
    let state = Address::new_unique();
    let fake = |name: &'static str, rotates: bool, refuses: bool| {
        let key = AnyKey {
            state_len: if rotates { 32 } else { 0 },
            ..AnyKey::new(ED25519, name.as_bytes(), 64)
        };
        let mut signer = Owner::new(key, {
            let asked = &asked;
            move |_| {
                asked.borrow_mut().push(name);
                match refuses {
                    true => Err("refused".into()),
                    false => Ok(vec![0; 64]),
                }
            }
        });
        if rotates {
            signer.update = state.to_bytes().to_vec();
        }
        signer
    };
    let payer = outer_signer();
    let run = |signers: &mut [Signing], instructions: &[Instruction]| {
        execute(signers, &payer, instructions, &Options::default())
            .map(|_| ())
            .map_err(|error| error.to_string())
    };

    let mut once = fake("once", true, false);
    let mut often = fake("often", false, false);
    run(&mut [once.at(NONCE), often.at(NONCE)], &[]).unwrap();
    assert_eq!(*asked.borrow(), ["often", "once"]);

    asked.borrow_mut().clear();
    let mut refuses = fake("refuses", false, true);
    run(&mut [once.at(NONCE), refuses.at(NONCE)], &[]).unwrap_err();
    assert_eq!(*asked.borrow(), ["refuses"]);

    asked.borrow_mut().clear();
    let foreign = transfer(&payer, &payer, 1);
    run(&mut [once.at(NONCE)], &[foreign]).unwrap_err();
    run(&mut [], &[]).unwrap_err();
    // Listed twice, or at the nonce of an account that is not finished.
    let mut same = fake("once", true, false);
    run(&mut [once.at(NONCE), same.at(NONCE)], &[]).unwrap_err();
    run(&mut [once.at([0; 32])], &[]).unwrap_err();
    let mut unfinished = once.at(NONCE);
    unfinished.approval.nonce_account = Some((payer, [0; 32]));
    run(&mut [unfinished], &[]).unwrap_err();
    // A program the transaction runs, asked writable.
    let program = Address::new_unique();
    let after = [Instruction::new_with_bytes(
        program,
        &[],
        vec![AccountMeta::new(program, false)],
    )];
    let options = Options {
        after: &after,
        ..Options::default()
    };
    execute(&mut [once.at(NONCE)], &payer, &[], &options).unwrap_err();
    // Unless the upgradeable loader is in the transaction: then it stays
    // writable.
    let upgradeable = [Instruction::new_with_bytes(
        program,
        &[],
        vec![
            AccountMeta::new(program, false),
            AccountMeta::new_readonly(bpf_loader_upgradeable::ID, false),
        ],
    )];
    let options = Options {
        after: &upgradeable,
        ..Options::default()
    };
    prepare(&[once.at(NONCE).approval], &payer, &[], &options).unwrap();
    // A sysvar or a builtin program asked writable: agave's reserved accounts,
    // which `fixtures/reserved.json` holds for the TypeScript SDK's test.
    let reserved = [
        address_lookup_table::ID,
        bpf_loader::ID,
        bpf_loader_deprecated::ID,
        bpf_loader_upgradeable::ID,
        compute_budget::ID,
        config::ID,
        ed25519_program::ID,
        feature::ID,
        loader_v4::ID,
        secp256k1_program::ID,
        secp256r1_program::ID,
        #[allow(deprecated)]
        stake::config::ID,
        stake::ID,
        system_program::ID,
        vote::ID,
        zk_elgamal_proof_program::ID,
        zk_token_proof_program::ID,
        sysvar::clock::ID,
        sysvar::epoch_rewards::ID,
        sysvar::epoch_schedule::ID,
        sysvar::fees::ID,
        sysvar::instructions::ID,
        sysvar::last_restart_slot::ID,
        sysvar::recent_blockhashes::ID,
        sysvar::rent::ID,
        sysvar::rewards::ID,
        sysvar::slot_hashes::ID,
        sysvar::slot_history::ID,
        sysvar::stake_history::ID,
        native_loader::ID,
        sysvar::ID,
    ];
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/reserved.json"
    ))
    .unwrap();
    let listed = reserved.map(|address| format!(r#"  "{address}""#));
    assert_eq!(fixture, format!("[\n{}\n]\n", listed.join(",\n")));
    for reserved in reserved {
        let after = [Instruction::new_with_bytes(
            program,
            &[],
            vec![AccountMeta::new(reserved, false)],
        )];
        let options = Options {
            after: &after,
            ..Options::default()
        };
        let error = execute(&mut [once.at(NONCE)], &payer, &[], &options).unwrap_err();
        assert!(
            error.to_string().contains("never writable"),
            "{reserved}: {error}"
        );
    }
    // A nonce account for two signers, or that is another signer's vector.
    for nonce in [payer, often.account.address()] {
        let [mut first, mut second] = [once.at(NONCE), often.at(NONCE)];
        first.approval.nonce_account = Some((nonce, NONCE));
        if nonce == payer {
            second.approval.nonce_account = Some((nonce, NONCE));
        }
        run(&mut [first, second], &[]).unwrap_err();
    }
    // An address off the curve, which no key signs a transaction for, as the
    // fee payer or a signer of an instruction before or after: a vector or
    // system address, which signs only in the Passthrough, or another PDA.
    let (vector, system) = (once.account.address(), once.account.system_address());
    let pda = Address::find_program_address(&[], &payer).0;
    for (address, error) in [
        (vector, "Passthrough"),
        (system, "Passthrough"),
        (pda, "off the curve"),
    ] {
        let refused = execute(&mut [once.at(NONCE)], &address, &[], &Options::default());
        assert!(
            refused.unwrap_err().to_string().contains(error),
            "{address}"
        );
        let signs = [transfer(&address, &payer, 1)];
        for options in [
            Options {
                before: &signs,
                ..Options::default()
            },
            Options {
                after: &signs,
                ..Options::default()
            },
        ] {
            let refused = execute(&mut [once.at(NONCE)], &payer, &[], &options);
            assert!(
                refused.unwrap_err().to_string().contains(error),
                "{address}"
            );
        }
    }
    // What the accounts run: a signer that is not an acting vector, or its
    // system address, signs the transaction itself.
    for address in [often.account.address(), pda] {
        let signers = vec![
            AccountMeta::new_readonly(vector, true),
            AccountMeta::new_readonly(address, true),
        ];
        let inner = Instruction::new_with_bytes(program, &[], signers);
        let refused = run(&mut [once.at(NONCE)], &[inner]);
        assert!(refused.unwrap_err().contains("off the curve"), "{address}");
    }
    assert!(asked.borrow().is_empty());

    // Too big for a V1 transaction once every signature is in.
    let mut big = Owner::new(AnyKey::new(ED25519, b"big", 4_096), |_| unreachable!());
    let error = run(&mut [once.at(NONCE), big.at(NONCE)], &[]).unwrap_err();
    assert!(
        error.contains("over the 4096 of a V1 transaction"),
        "{error}"
    );
    // Small enough, but over the 12 signatures of a V1 transaction.
    let signs = |signer: Address| {
        Instruction::new_with_bytes(payer, &[], vec![AccountMeta::new_readonly(signer, true)])
    };
    let signing: Vec<Instruction> = (1..=12)
        .map(|seed| signs(Address::from(key(seed).verifying_key().to_bytes())))
        .collect();
    let options = Options {
        before: &signing,
        ..Options::default()
    };
    let error = execute(&mut [once.at(NONCE)], &payer, &[], &options).unwrap_err();
    assert!(error.to_string().contains("signature"), "{error}");
    // Or its 64 instructions.
    let options = Options {
        after: &vec![Instruction::new_with_bytes(payer, &[], vec![]); 63],
        ..Options::default()
    };
    let error = execute(&mut [once.at(NONCE)], &payer, &[], &options).unwrap_err();
    assert!(error.to_string().contains("instruction"), "{error}");
    // Or its 64 addresses.
    let many = Instruction::new_with_bytes(
        Address::new_unique(),
        &[],
        (0..64)
            .map(|_| AccountMeta::new_readonly(Address::new_unique(), false))
            .collect(),
    );
    let options = Options {
        after: &[many],
        ..Options::default()
    };
    let error = execute(&mut [once.at(NONCE)], &payer, &[], &options).unwrap_err();
    assert!(error.to_string().contains("address"), "{error}");
    // Small enough, but an instruction would start past 64 KiB of the sysvar.
    let wide = Instruction::new_with_bytes(
        payer,
        &[],
        vec![AccountMeta::new_readonly(payer, false); 64],
    );
    let options = Options {
        after: &vec![wide; 32],
        ..Options::default()
    };
    let error = execute(&mut [once.at(NONCE)], &payer, &[], &options).unwrap_err();
    assert!(error.to_string().contains("past 64 KiB"), "{error}");
    // The audit's case: nine transfers of 250 accounts each, every one of
    // them the fee payer's.
    let mut padded = transfer(&payer, &payer, 0);
    padded
        .accounts
        .resize(250, AccountMeta::new_readonly(payer, false));
    let options = Options {
        after: &vec![padded; 9],
        ..Options::default()
    };
    let error = execute(&mut [once.at(NONCE)], &payer, &[], &options).unwrap_err();
    assert!(error.to_string().contains("past 64 KiB"), "{error}");
    assert!(asked.borrow().is_empty());

    // A signature of another length than the digest covers stops the
    // signing before the one-time key.
    let mut short = Owner::new(AnyKey::new(ED25519, b"short", 64), |_| {
        asked.borrow_mut().push("short");
        Ok(vec![0; 63])
    });
    run(&mut [once.at(NONCE), short.at(NONCE)], &[]).unwrap_err();
    assert_eq!(*asked.borrow(), ["short"]);
}

/// Two keys on two machines: each prepares the transaction, with a signer for
/// the other's key that cannot sign, and one of them puts both signatures in.
#[test]
fn keys_on_separate_machines_sign_one_transaction() {
    let absent = |seed| {
        Owner::new(
            AnyKey::new(ED25519, &ed25519_pubkey(&key(seed)), 64),
            |_| unreachable!(),
        )
    };
    let (payer, receiver) = (outer_signer(), Address::new_unique());
    let (mut one, mut two) = (ed25519(&key(1)), ed25519(&key(2)));
    let withdraw = [create_withdraw_instruction(
        &one.account.address(),
        &receiver,
        1,
    )];
    let prepared =
        |signers: &[Approval]| prepare(signers, &payer, &withdraw, &Options::default()).unwrap();

    let first = prepared(&[one.at(NONCE).approval, absent(2).at(NONCE).approval]);
    let second = prepared(&[absent(1).at(NONCE).approval, two.at(NONCE).approval]);
    assert_eq!(first.digest, second.digest);
    let signatures = [
        one.sign(&first.digest).unwrap(),
        two.sign(&second.digest).unwrap(),
    ];
    first.clone().finish(&signatures[..1]).unwrap_err();
    let mut world = [accounts(&key(1)), accounts(&key(2))].concat();
    world.push((receiver, Account::new(FUNDS, 0, &Address::default())));
    send(
        &mollusk(),
        &first.finish(&signatures).unwrap(),
        &world,
        &[Check::success()],
    );
}

/// `fixtures/preflight.json`, which the TypeScript SDK runs too: what is
/// refused before any key signs, and the most that is not.
#[test]
fn preflight_is_the_fixtures() {
    const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/preflight.json");
    let fixture: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(FILE).unwrap()).unwrap();
    let address = |value: &serde_json::Value| value.as_str().unwrap().parse::<Address>().unwrap();
    let (fee_payer, verifier) = (address(&fixture["feePayer"]), address(&fixture["verifier"]));
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let signature_len = case["signatureLength"].as_u64().unwrap() as usize;
        let nonce = case["nonce"].as_str().map_or([0xff; 32], |hex| {
            core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        });
        let signed = RefCell::new(0);
        let mut signers: Vec<Signing> = (0..case["signers"].as_u64().unwrap() as u8)
            .map(|i| {
                let byte = if case["sameAccount"] == true {
                    1
                } else {
                    i + 1
                };
                let key = vector_testing::AnyKey {
                    verifier,
                    identity: vec![byte; 32],
                    identity_len: 32,
                    signature_len,
                    state_len: 0,
                };
                let signed = &signed;
                vector_signer::Account::new(key)
                    .at(nonce, vec![])
                    .sign_with(move |_| {
                        *signed.borrow_mut() += 1;
                        Ok(vec![0; signature_len])
                    })
            })
            .collect();
        let result = execute(&mut signers, &fee_payer, &[], &Options::default());
        match case["error"].as_str() {
            None => assert!(result.is_ok(), "{name}: {:?}", result.err()),
            Some(error) => {
                let Err(refused) = result else {
                    panic!("{name} is not refused")
                };
                let refused = refused.to_string().to_lowercase();
                assert!(refused.contains(&error.to_lowercase()), "{name}: {refused}");
                assert_eq!(*signed.borrow(), 0, "{name}");
            }
        }
    }
}

/// An identity length `create` can't plan `Initialize`s for, less than the
/// identity's or more than an account holds, is an error, not a panic.
#[test]
fn an_identity_len_that_cannot_be_planned_is_an_error() {
    let payer = outer_signer();
    for identity_len in [31, 10 * 1024 * 1024] {
        let key = AnyKey {
            identity_len,
            ..AnyKey::new(ED25519, &[1; 32], 64)
        };
        let account = vector_signer::Account::new(key.clone());
        let error = account.initialize(&payer).unwrap_err();
        assert!(error.to_string().contains("identity_len"), "{error}");
        let from = vector_signer::Account::new(AnyKey::new(ED25519, &[2; 32], 64));
        from.migrate(&payer, &key).unwrap_err();
    }
}

/// A key whose `update` is another each time it is asked: the `Verify` carries
/// the update its signature was encoded after, as asked once.
#[test]
fn a_key_is_asked_its_update_once() {
    struct Fickle(std::sync::atomic::AtomicU8);
    impl vector_signer::Key for Fickle {
        type Update = ();
        fn verifier(&self) -> Address {
            ED25519
        }
        fn identity(&self) -> Vec<u8> {
            vec![1; 32]
        }
        fn state_len(&self) -> u16 {
            1
        }
        fn update(&self, _: &()) -> Result<Vec<u8>, vector_signer::SignError> {
            Ok(vec![self
                .0
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)])
        }
        fn signature_len(&self) -> usize {
            1
        }
        // The signature is the update it comes after.
        fn encode(&self, update: &[u8], _: Vec<u8>) -> Result<Vec<u8>, vector_signer::SignError> {
            Ok(update.to_vec())
        }
    }
    let account = vector_signer::Account::new(Fickle(0.into()));
    let signing = account.at(NONCE, ()).sign_with(|_| Ok(vec![]));
    let executed = execute(&mut [signing], &outer_signer(), &[], &Options::default());
    // One update, at 0, of 1 byte, then the signature.
    let [count, 0, 0, 1, 0, update, signature] = executed.unwrap().instructions[0].data[..] else {
        panic!("not one update of one byte and a signature of one");
    };
    assert_eq!((count, update), (1, signature));
}

/// A key whose verifier reads one more account: its `Verify` carries it after
/// the digest, the digest covers it, and the `Advance` lands.
#[test]
fn a_verify_carries_the_accounts_its_key_asks_for() {
    struct Extra(AnyKey, Address);
    impl vector_signer::Key for Extra {
        type Update = Vec<u8>;
        fn verifier(&self) -> Address {
            self.0.verifier
        }
        fn identity(&self) -> Vec<u8> {
            self.0.identity.clone()
        }
        fn update(&self, update: &Vec<u8>) -> Result<Vec<u8>, vector_signer::SignError> {
            self.0.update(update)
        }
        fn signature_len(&self) -> usize {
            self.0.signature_len
        }
        fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
            self.0.message(digest)
        }
        fn verify_accounts(&self) -> Vec<AccountMeta> {
            vec![AccountMeta::new_readonly(self.1, false)]
        }
    }
    let mut one = ed25519(&key(1));
    let signed = |extra: Address, one: &mut crate::keys::Owner| {
        let account = vector_signer::Account::new(Extra(one.account.key().clone(), extra));
        let signing = account
            .at(NONCE, vec![])
            .sign_with(|m| one.sign(m.try_into()?));
        execute(&mut [signing], &outer_signer(), &[], &Options::default()).unwrap()
    };
    let extra = Address::new_unique();
    let executed = signed(extra, &mut one);
    assert_eq!(
        executed.instructions[0].accounts[2],
        AccountMeta::new_readonly(extra, false)
    );
    assert_ne!(
        executed.digest,
        signed(Address::new_unique(), &mut one).digest
    );

    let mut world = accounts(&key(1)).to_vec();
    world.push((extra, Account::new(FUNDS, 0, &Address::default())));
    let world = send(
        &mollusk(),
        &executed.instructions,
        &world,
        &[Check::success()],
    );
    assert_eq!(world[0].1.data[..32], executed.digest);
}
