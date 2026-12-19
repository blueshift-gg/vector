//! A `Passthrough` gives the account's signature to the programs it calls,
//! and one of them could pass it back to Vector: to close the account, empty
//! it, close a nonce account, or give it another key. The runtime refuses any
//! call into a program already running, unless it calls itself, so only what
//! a `Passthrough` calls directly, as the transaction signed, reaches Vector.
//! Vector relies on that: if the runtime ever stopped refusing, this test
//! fails.

use ed25519_dalek::SigningKey;
use mollusk_svm::{
    program::{
        create_keyed_account_for_builtin_program, keyed_account_for_system_program, Builtin,
    },
    result::types::TransactionProgramResult,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_program_runtime::solana_sbpf::program::BuiltinFunctionDefinition;
use solana_system_interface::instruction::transfer;
use vector_signer::{
    create_close_instruction, create_close_nonce_instruction, create_withdraw_instruction, execute,
    ID as PROGRAM_ID,
};
use vector_testing::{outer_signer, NEVER_EXPIRES};

use crate::common::{account_len, at, build_vector_account, process_transaction, NONCE};
use crate::keys::{ed25519, ed25519_pubkey, ED25519};

/// A program that calls the program named by its first account with the rest,
/// as signer and writable as it was given them, and its own data.
const RELAY: Address = Address::new_from_array([0xee; 32]);

solana_program_runtime::declare_process_instruction!(Relay, 1, |invoke_context| {
    let instruction = {
        let context = invoke_context
            .transaction_context
            .get_current_instruction_context()?;
        let accounts = (1..context.get_number_of_instruction_accounts())
            .map(|i| {
                Ok(AccountMeta {
                    pubkey: *context.get_key_of_instruction_account(i)?,
                    is_signer: context.is_instruction_account_signer(i)?,
                    is_writable: context.is_instruction_account_writable(i)?,
                })
            })
            .collect::<Result<_, InstructionError>>()?;
        Instruction {
            program_id: *context.get_key_of_instruction_account(0)?,
            accounts,
            data: context.get_instruction_data().to_vec(),
        }
    };
    invoke_context.native_invoke_signed(instruction, &[])?;
    Ok(())
});

/// The relay calling `called` with the accounts and data it has.
fn relayed(called: Instruction) -> Instruction {
    let mut accounts = vec![AccountMeta::new_readonly(called.program_id, false)];
    accounts.extend(called.accounts);
    Instruction {
        program_id: RELAY,
        accounts,
        data: called.data,
    }
}

/// The account signs a `Passthrough` of a program, which passes the
/// signature back to Vector. Called directly, each instruction acts; called by
/// that program, the runtime refuses the call.
#[test]
fn a_program_the_account_signs_for_cannot_call_back_in_as_it() {
    let key = SigningKey::from_bytes(&[5; 32]);
    let identity = ed25519_pubkey(&key);
    let (vector, system) = (
        ed25519(&key).account.address(),
        ed25519(&key).account.system_address(),
    );
    // It pays for the `Migrate`, which it signs.
    let receiver = outer_signer();
    let nonce = Address::new_unique();
    let mut mollusk = at(1);
    mollusk.program_cache.add_builtin(Builtin {
        program_id: RELAY,
        name: "relay",
        register_fn: Relay::register,
    });
    let lamports = mollusk.sysvars.rent.minimum_balance(account_len(&identity)) + 5_000_000;
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let accounts = vec![
        (
            vector,
            build_vector_account(NONCE, &ED25519, &identity, lamports, &identity),
        ),
        (system, Account::new(7_000_000, 0, &system_program)),
        (receiver, Account::new(1_000_000, 0, &system_program)),
        (
            nonce,
            Account {
                lamports: 1_000_000,
                data: [&[0; 32][..], vector.as_ref(), &0u64.to_le_bytes()].concat(),
                owner: PROGRAM_ID,
                executable: false,
                rent_epoch: 0,
            },
        ),
        (system_program, system_program_account),
        (
            RELAY,
            create_keyed_account_for_builtin_program(&RELAY, "relay").1,
        ),
    ];

    // Another Ed25519 key.
    let other = ed25519(&SigningKey::from_bytes(&[6; 32]));
    let migrate = vector_signer::Account::from_address(vector, other.account.key().clone())
        .migrate(&receiver, other.account.key())
        .unwrap()
        .remove(0);
    // Verify, Advance, then the Passthrough at 2.
    let run = |instruction: Instruction| {
        let executed = execute(
            &mut [ed25519(&key).at(NONCE)],
            &outer_signer(),
            &[instruction],
            &NEVER_EXPIRES,
        )
        .unwrap();
        process_transaction(&mollusk, &executed.instructions, &accounts, &[])
    };

    // The relay passes a signature on: the system account's, to the System
    // program.
    let pay = run(relayed(transfer(&system, &receiver, 1)));
    assert_eq!(pay.program_result, TransactionProgramResult::Success);

    for called in [
        create_close_instruction(&vector, &receiver),
        create_withdraw_instruction(&vector, &receiver, 1),
        create_close_nonce_instruction(&vector, &nonce, &receiver),
        migrate,
    ] {
        let direct = run(called.clone());
        assert_eq!(direct.program_result, TransactionProgramResult::Success);

        let by_relay = run(relayed(called));
        assert_eq!(
            by_relay.program_result,
            TransactionProgramResult::UnknownError(2, InstructionError::ReentrancyNotAllowed)
        );
    }
}
