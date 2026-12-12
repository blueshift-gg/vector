//! A test harness for a verifier of Vector accounts.
//!
//! It runs the Vector program and yours in Mollusk. Describe a key of your
//! scheme as a [`Key`], and it takes the key through what every verifier has
//! to support: an account is created, its advance lands, and through it the
//! account withdraws, closes, and signs for another program. The helpers
//! below build the accounts and transactions of your own tests.
//!
//! ```ignore
//! fn mollusk() -> Mollusk {
//!     let mut mollusk = Mollusk::new(&my_verifier::ID, "../target/deploy/my_verifier");
//!     load_vector(&mut mollusk);
//!     mollusk
//! }
//! ```

use mollusk_svm::{
    program::{create_program_account_loader_v3, keyed_account_for_system_program, loader_keys},
    result::{types::TransactionResult, Check},
    Mollusk,
};
use mollusk_svm_programs_token::token::{self, keyed_account};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_option::COption;
use solana_program_pack::Pack;
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_close_instruction,
    create_initialize_instruction, create_initialize_instructions, create_passthrough_instruction,
    create_withdraw_instruction, execute, find_system_pda, find_vector_pda, vector_seed,
    AdvanceSigner, Options, PassthroughSigner, VectorAccount, VectorSigner, ID as PROGRAM_ID,
};
use spl_token_interface::{
    instruction::{mint_to, set_authority, AuthorityType},
    state::{Account as TokenAccount, AccountState, Mint},
};

/// Sign an advance with one key: its `Verify`, then the advance, to put
/// together after `pre_instructions`. `sign` signs the advance's message, as
/// the signer's verifier checks it: most are over
/// [`signed`](solana_vector_sdk::signed) of it. Put any passthrough among `pre_instructions` or
/// `post_instructions`, so the signature covers it. Pass `fee_payer` when it
/// is also an account of one of those instructions. `valid_until` is the last
/// slot it may land in; `None` for no expiry.
///
/// For several signers, sign their one [`advance_message`] and build the
/// advance with [`create_advance_instructions`].
pub fn sign_advance_instructions<S: AsRef<[u8]>>(
    signer: AdvanceSigner,
    nonce: &[u8; 32],
    sign: impl FnOnce(&[u8; 32]) -> S,
    pre_instructions: &[Instruction],
    post_instructions: &[Instruction],
    fee_payer: Option<&Address>,
    valid_until: Option<u64>,
) -> Vec<Instruction> {
    let message = advance_message(
        &[(signer, *nonce)],
        pre_instructions,
        post_instructions,
        fee_payer,
        valid_until,
    );
    let signature = sign(&message);
    create_advance_instructions(&message, &[(signer, signature.as_ref())], valid_until)
}

/// Initial nonce used for advance/close messages across the suite.
pub const NONCE: [u8; 32] = [0xff; 32];

/// Rent of a small account, for the tests that only need some.
pub const RENT: u64 = 1_500_000;

/// Loads the Vector program at its address: the build in this crate,
/// `vector.so`.
pub fn load_vector(mollusk: &mut Mollusk) {
    mollusk.add_program_with_loader_and_elf(
        &PROGRAM_ID,
        &loader_keys::LOADER_V3,
        include_bytes!("../vector.so"),
    );
}

/// What an account created with `key` holds after its header once it is
/// complete: the key, and what its verifier adds to make `identity_len`
/// bytes.
pub fn stored(
    mut mollusk: Mollusk,
    verifier: &Address,
    key: &[u8],
    identity_len: usize,
) -> Vec<u8> {
    if identity_len == key.len() {
        return key.to_vec();
    }
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let (vector, _) = find_vector_pda(verifier, key);
    let mut accounts = vec![
        (payer, Account::new(10_000_000_000, 0, &system_program)),
        (vector, Account::default()),
        (system_program, system_program_account),
        (*verifier, create_program_account_loader_v3(verifier)),
    ];
    // Each in a transaction of its own: all of them may cost more than one
    // transaction gets.
    for initialize in create_initialize_instructions(&payer, verifier, key, identity_len) {
        accounts = mollusk
            .process_and_validate_instruction(&initialize, &accounts, &[Check::success()])
            .resulting_accounts;
    }
    accounts[1].1.data[VectorAccount::HEADER_LEN..].to_vec()
}

/// Length of the account that stores `identity` after its header.
pub fn account_len(identity: &[u8]) -> usize {
    VectorAccount::HEADER_LEN + identity.len()
}

/// Run `instructions` as one transaction and check its result. The
/// instructions sysvar then holds all of them with message-level flags, as
/// on a cluster; Mollusk's instruction chains give each instruction a sysvar
/// of its own. The fee payer is an account of none of the instructions and
/// is left out of the resulting accounts. So is the message a `Verify`
/// names, its second account: an address where no account is, which Mollusk
/// still wants one for.
pub fn process_transaction(
    mollusk: &Mollusk,
    instructions: &[&Instruction],
    accounts: &[(Address, Account)],
    checks: &[Check],
) -> TransactionResult {
    let instructions: Vec<Instruction> = instructions.iter().map(|&ix| ix.clone()).collect();
    let payer = Address::new_unique();
    let mut accounts = accounts.to_vec();
    let given = accounts.len();
    for instruction in &instructions {
        let verify = instruction.program_id != PROGRAM_ID;
        let message = instruction.accounts.get(1).map(|meta| meta.pubkey);
        if let Some(message) = message
            .filter(|message| verify && accounts.iter().all(|(address, _)| address != message))
        {
            accounts.push((message, Account::default()));
        }
    }
    let messages: Vec<Address> = accounts[given..].iter().map(|(key, _)| *key).collect();
    accounts.push((payer, Account::new(10_000_000_000, 0, &Address::default())));
    let mut result = mollusk.process_and_validate_transaction_instructions(
        &instructions,
        &accounts,
        checks,
        Some(&payer),
    );
    result
        .resulting_accounts
        .retain(|(key, _)| *key != payer && !messages.contains(key));
    result
}

/// The account header for `identity` at `nonce`.
fn header(nonce: [u8; 32], verifier: &Address, identity: &[u8]) -> Vec<u8> {
    let (vector, bump) = find_vector_pda(verifier, identity);
    let (_, system_bump) = find_system_pda(&vector);
    [
        &nonce[..],
        &vector_seed(verifier, identity),
        verifier.as_ref(),
        &0u64.to_le_bytes(),
        &[bump, system_bump, 0, 0, 0, 0, 0, 0],
    ]
    .concat()
}

/// Build a vector account created with `identity`. `stored_identity` is
/// what it holds after its header now: the identity, unless its key has
/// changed since.
pub fn build_vector_account(
    nonce: [u8; 32],
    verifier: &Address,
    identity: &[u8],
    lamports: u64,
    stored_identity: &[u8],
) -> Account {
    Account {
        lamports,
        data: expected_advanced_data(nonce, verifier, identity, stored_identity),
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

/// Expected on-chain account data after a successful advance: the header
/// with `nonce = next_nonce` followed by the unchanged identity.
pub fn expected_advanced_data(
    next_nonce: [u8; 32],
    verifier: &Address,
    identity: &[u8],
    stored_identity: &[u8],
) -> Vec<u8> {
    [
        header(next_nonce, verifier, identity),
        stored_identity.to_vec(),
    ]
    .concat()
}

/// A key of the scheme under test, for the scenarios every verifier has to
/// support.
pub struct Key<'a> {
    /// What the lines that print compute units call the scheme.
    pub name: &'a str,
    pub verifier: &'a Address,
    /// What the account is created with.
    pub identity: &'a [u8],
    /// Length of the identity once its verifier has added to it: that of
    /// `identity`, for one that adds nothing.
    pub identity_len: usize,
    /// Signs an advance's message.
    pub sign: &'a dyn Fn(&[u8; 32]) -> Vec<u8>,
    /// A fresh Mollusk with Vector and the verifier loaded.
    pub mollusk: fn() -> Mollusk,
}

impl Key<'_> {
    /// What the account holds after its header: see [`stored`].
    pub fn stored(&self) -> Vec<u8> {
        stored(
            (self.mollusk)(),
            self.verifier,
            self.identity,
            self.identity_len,
        )
    }

    /// `[Verify, Advance]` at `NONCE`, signed over the transaction they make
    /// with `post`.
    fn sign_advance(&self, post: &[Instruction]) -> Vec<Instruction> {
        let signer = AdvanceSigner::new(self.verifier, self.identity);
        sign_advance_instructions(signer, &NONCE, self.sign, &[], post, None, None)
    }

    /// The key's vector account at `NONCE`, holding `extra` above its rent,
    /// and a mollusk with room for any scheme.
    fn vector(&self, extra: u64) -> (Mollusk, Address, Account) {
        let mut mollusk = (self.mollusk)();
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let stored = self.stored();
        let rent = mollusk.sysvars.rent.minimum_balance(account_len(&stored));
        let account =
            build_vector_account(NONCE, self.verifier, self.identity, rent + extra, &stored);
        (
            mollusk,
            find_vector_pda(self.verifier, self.identity).0,
            account,
        )
    }

    /// `Initialize` creates the account at the address of the verifier and
    /// the key, names the verifier in its header and stores the key as given.
    pub fn initialize(&self) {
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let payer = Address::new_unique();
        let (vector, _) = find_vector_pda(self.verifier, self.identity);
        let result = (self.mollusk)().process_and_validate_instruction(
            &create_initialize_instruction(&payer, self.verifier, self.identity),
            &[
                (payer, Account::new(1_000_000_000, 0, &system_program)),
                (vector, Account::default()),
                (system_program, system_program_account),
                (
                    *self.verifier,
                    create_program_account_loader_v3(self.verifier),
                ),
            ],
            &[
                Check::success(),
                Check::account(&vector)
                    .owner(&PROGRAM_ID)
                    .space(account_len(self.identity))
                    .build(),
            ],
        );
        let data = &result.get_account(&vector).unwrap().data;
        assert_eq!(&data[VectorAccount::HEADER_LEN..], self.identity);
        assert_eq!(&data[64..96], self.verifier.as_ref());
        println!(
            "{} initialize: {} CUs",
            self.name, result.compute_units_consumed
        );
    }

    /// An advance with nothing around it moves the nonce to its message.
    pub fn advance_empty(&self) {
        let (mollusk, vector, account) = self.vector(0);
        let next_nonce = advance_message(
            &[(AdvanceSigner::new(self.verifier, self.identity), NONCE)],
            &[],
            &[],
            None,
            None,
        );
        let expected =
            expected_advanced_data(next_nonce, self.verifier, self.identity, &self.stored());
        let result = process_transaction(
            &mollusk,
            &refs(&self.sign_advance(&[])),
            &[(vector, account)],
            &[
                Check::success(),
                Check::account(&vector).data(&expected).build(),
            ],
        );
        println!(
            "{} advance: {} CUs",
            self.name, result.compute_units_consumed
        );
    }

    /// The key as a client's signer.
    pub fn signer(&self) -> VectorSigner<'_> {
        VectorSigner {
            identity_len: self.identity_len,
            ..VectorSigner::new(*self.verifier, self.identity, |message| {
                Ok((self.sign)(message))
            })
        }
    }

    /// Run `instruction` as the account, in a transaction of its own.
    fn execute(&self, instruction: Instruction) -> Vec<Instruction> {
        execute(
            &mut [self.signer().at(NONCE)],
            &Address::new_unique(),
            &[instruction],
            &Options::default(),
        )
        .unwrap()
        .instructions
    }

    /// A `Close` run as the account sends every lamport to the receiver, and
    /// leaves the account empty and the System program's.
    pub fn close_via_advance(&self) {
        let (mollusk, vector, account) = self.vector(0);
        let lamports = account.lamports;
        let eoa = Address::new_unique();
        let eoa_lamports = 10_000_000_000;

        process_transaction(
            &mollusk,
            &refs(&self.execute(create_close_instruction(&vector, &eoa))),
            &[
                (vector, account),
                (eoa, Account::new(eoa_lamports, 0, &Address::default())),
            ],
            &[
                Check::success(),
                Check::account(&vector)
                    .lamports(0)
                    .space(0)
                    .owner(&Address::default())
                    .build(),
                Check::account(&eoa)
                    .lamports(eoa_lamports + lamports)
                    .build(),
            ],
        );
    }

    /// A `Withdraw` run as the account moves its lamports to the receiver.
    pub fn withdraw_via_advance(&self) {
        let (mollusk, vector, account) = self.vector(5_000_000);
        let lamports = account.lamports;
        let amount = 3_000_000;
        let eoa = Address::new_unique();
        let eoa_lamports = 10_000_000_000;

        process_transaction(
            &mollusk,
            &refs(&self.execute(create_withdraw_instruction(&vector, &eoa, amount))),
            &[
                (vector, account),
                (eoa, Account::new(eoa_lamports, 0, &Address::default())),
            ],
            &[
                Check::success(),
                Check::account(&vector).lamports(lamports - amount).build(),
                Check::account(&eoa).lamports(eoa_lamports + amount).build(),
            ],
        );
    }

    /// The SPL mint-authority round trip: a passthrough hands the mint
    /// authority to an EOA, which mints and hands it back.
    pub fn round_trip_spl(&self) {
        let (verifier, identity) = (self.verifier, self.identity);
        let stored_identity = &self.stored();
        let mut mollusk = (self.mollusk)();
        token::add_program(&mut mollusk);
        mollusk.compute_budget.compute_unit_limit = 1_400_000;

        let (token_program, token_program_account) = keyed_account();
        let (eoa, eoa_account) = (
            Address::new_unique(),
            Account::new(10_000_000_000, 0, &Address::default()),
        );

        let (vector, _) = find_vector_pda(verifier, identity);
        let vector_account = build_vector_account(
            NONCE,
            verifier,
            identity,
            mollusk
                .sysvars
                .rent
                .minimum_balance(account_len(stored_identity)),
            stored_identity,
        );

        let (mint, mint_account) = (
            Address::new_unique(),
            token::create_account_for_mint(Mint {
                mint_authority: COption::Some(vector),
                supply: 0,
                decimals: 6,
                is_initialized: true,
                freeze_authority: COption::None,
            }),
        );

        let (destination, destination_account) = (
            Address::new_unique(),
            token::create_account_for_token_account(TokenAccount {
                mint,
                owner: Address::new_unique(),
                amount: 0,
                delegate: COption::None,
                state: AccountState::Initialized,
                is_native: COption::None,
                delegated_amount: 0,
                close_authority: COption::None,
            }),
        );

        let pda_to_eoa_ix = set_authority(
            &token::ID,
            &mint,
            Some(&eoa),
            AuthorityType::MintTokens,
            &vector,
            &[],
        )
        .unwrap();
        let mint_to_ix = mint_to(&token::ID, &mint, &destination, &eoa, &[], 10_000).unwrap();
        let eoa_to_pda_ix = set_authority(
            &token::ID,
            &mint,
            Some(&vector),
            AuthorityType::MintTokens,
            &eoa,
            &[],
        )
        .unwrap();

        // The passthrough hands the mint authority over, signing as the account.
        // The transaction is `[verify, advance, passthrough, mint_to,
        // eoa_to_pda]`, and the advance's signature covers all of it but the
        // `Verify`.
        let passthrough_ix = create_passthrough_instruction(
            &[PassthroughSigner::vector(verifier, identity)],
            &[pda_to_eoa_ix],
        );
        let post_ixs = [
            passthrough_ix.clone(),
            mint_to_ix.clone(),
            eoa_to_pda_ix.clone(),
        ];
        let advance_ixs = self.sign_advance(&post_ixs);

        let next_nonce = advance_message(
            &[(AdvanceSigner::new(verifier, identity), NONCE)],
            &[],
            &post_ixs,
            None,
            None,
        );

        let expected_vector_data =
            expected_advanced_data(next_nonce, verifier, identity, stored_identity);

        let accounts = [
            (vector, vector_account),
            (token_program, token_program_account),
            (mint, mint_account),
            (destination, destination_account),
            (eoa, eoa_account),
        ];

        let mut expected_mint_data = vec![0u8; Mint::LEN];
        Mint::pack(
            Mint {
                mint_authority: COption::Some(vector),
                supply: 10_000,
                decimals: 6,
                is_initialized: true,
                freeze_authority: COption::None,
            },
            &mut expected_mint_data,
        )
        .unwrap();

        let transaction: Vec<&Instruction> = advance_ixs
            .iter()
            .chain([&passthrough_ix, &mint_to_ix, &eoa_to_pda_ix])
            .collect();
        let result = process_transaction(
            &mollusk,
            &transaction,
            &accounts,
            &[
                Check::success(),
                Check::account(&vector).data(&expected_vector_data).build(),
                Check::account(&mint).data(&expected_mint_data).build(),
            ],
        );
        println!(
            "verifier {} spl-round-trip: {} CUs",
            verifier, result.compute_units_consumed
        );
    }
}

/// `instructions` as the references [`process_transaction`] takes.
pub fn refs(instructions: &[Instruction]) -> Vec<&Instruction> {
    instructions.iter().collect()
}
