//! A test harness for a verifier of Vector accounts.
//!
//! It runs the Vector program and yours in Mollusk. Describe a key of your
//! scheme as a [`Scheme`], and it takes the key through what every verifier has
//! to support: an account is created, its advance lands, and through it the
//! account withdraws, closes, and signs for another program; and what none
//! may accept is refused. The helpers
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
    result::{
        types::{TransactionProgramResult, TransactionResult},
        Check,
    },
    Mollusk,
};
use mollusk_svm_programs_token::token::{self, keyed_account};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::ProgramError;
use solana_program_option::COption;
use solana_program_pack::Pack;
use spl_token_interface::{
    instruction::{mint_to, set_authority, AuthorityType},
    state::{Account as TokenAccount, AccountState, Mint},
};
use vector_interface::{split_verify, STATE_LEN};
use vector_signer::{
    create_close_instruction, create_withdraw_instruction, execute, find_system_pda,
    find_vector_pda, prepare, Account as Vector, Executed, Key, Options, Prepared, SignError,
    Signing, VectorAccount, ID as PROGRAM_ID,
};

/// A key of any verifier, as the bytes it is made of: for a test that signs
/// by hand, or badly. What it signs is the digest itself, and its signature
/// is carried as given.
#[derive(Clone)]
pub struct AnyKey {
    pub verifier: Address,
    pub identity: Vec<u8>,
    /// Of the identity once the verifier has added to it.
    pub identity_len: usize,
    pub signature_len: usize,
    pub state_len: u16,
}

impl AnyKey {
    /// The key `identity` of `verifier`, whole as given, that never changes.
    pub fn new(verifier: Address, identity: &[u8], signature_len: usize) -> Self {
        Self {
            verifier,
            identity: identity.to_vec(),
            identity_len: identity.len(),
            signature_len,
            state_len: 0,
        }
    }
}

impl Key for AnyKey {
    /// The update itself.
    type Update = Vec<u8>;

    fn verifier(&self) -> Address {
        self.verifier
    }
    fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }
    fn identity_len(&self) -> usize {
        self.identity_len
    }
    fn state_len(&self) -> u16 {
        self.state_len
    }
    fn update(&self, update: &Vec<u8>) -> Result<Vec<u8>, SignError> {
        Ok(update.clone())
    }
    fn signature_len(&self) -> usize {
        self.signature_len
    }
    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        digest.to_vec()
    }
}

/// Options of a transaction that never expires, with nothing before or after.
pub const NEVER_EXPIRES: Options = Options {
    before: &[],
    after: &[],
    valid_until: u64::MAX,
};

/// A new address on the curve, which a key signs a transaction for: the fee
/// payer's, or a signer's outside the Passthrough. `execute` refuses one off
/// it.
pub fn outer_signer() -> Address {
    std::iter::repeat_with(Address::new_unique)
        .find(Address::is_on_curve)
        .unwrap()
}

/// The `Passthrough` that runs `instructions` as the accounts of `signers`, to
/// change before they sign it: pass it as one of [`Options::after`].
pub fn passthrough(signers: &mut [Signing], instructions: &[Instruction]) -> Instruction {
    let payer = outer_signer();
    let executed = execute(signers, &payer, instructions, &NEVER_EXPIRES).unwrap();
    executed.instructions.into_iter().last().unwrap()
}

/// The transaction that runs `instructions` as the account of `verifier` and
/// `identity`, at `nonce`, for a test that signs it by hand, or badly: see
/// [`Prepared::finish`]. `update` is what the `Advance` writes over the
/// start of the identity: the key's `state_len` is its length, so none is
/// a key that never changes, whose `Verify` is the signature alone. The
/// digest covers it, and `signature_len`, the length of the signature to
/// come.
pub fn unsigned(
    verifier: &Address,
    identity: &[u8],
    signature_len: usize,
    update: &[u8],
    nonce: [u8; 32],
    instructions: &[Instruction],
) -> Prepared {
    let key = AnyKey {
        state_len: update.len().try_into().unwrap(),
        ..AnyKey::new(*verifier, identity, signature_len)
    };
    let payer = outer_signer();
    prepare(
        &[Vector::new(key).at(nonce, update.to_vec())],
        &payer,
        instructions,
        &NEVER_EXPIRES,
    )
    .unwrap()
}

/// A key whose `Verify` carries the updates it is given: see
/// [`unsigned_updates`].
#[derive(Clone)]
struct UpdatesKey {
    key: AnyKey,
}

impl Key for UpdatesKey {
    type Update = Vec<(u16, Vec<u8>)>;

    fn verifier(&self) -> Address {
        self.key.verifier
    }
    fn identity(&self) -> Vec<u8> {
        self.key.identity.clone()
    }
    fn identity_len(&self) -> usize {
        self.key.identity_len
    }
    fn state_len(&self) -> u16 {
        self.key.state_len
    }
    fn update(&self, _: &Self::Update) -> Result<Vec<u8>, SignError> {
        Ok(vec![])
    }
    fn updates(&self, updates: &Self::Update, _: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, SignError> {
        Ok(updates.clone())
    }
    fn signature_len(&self) -> usize {
        self.key.signature_len
    }
    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        digest.to_vec()
    }
}

/// [`unsigned`], with `updates` of the state, each an offset in it and the
/// bytes there, in place of one over its start: for a test of how a verifier
/// reads the state they make. `state_len` is the key's.
pub fn unsigned_updates(
    verifier: &Address,
    identity: &[u8],
    signature_len: usize,
    state_len: u16,
    updates: &[(u16, Vec<u8>)],
    nonce: [u8; 32],
    instructions: &[Instruction],
) -> Prepared {
    let key = UpdatesKey {
        key: AnyKey {
            state_len,
            ..AnyKey::new(*verifier, identity, signature_len)
        },
    };
    let payer = outer_signer();
    prepare(
        &[Vector::new(key).at(nonce, updates.to_vec())],
        &payer,
        instructions,
        &NEVER_EXPIRES,
    )
    .unwrap()
}

/// Initial nonce used for advance/close digests across the suite.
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

/// The verifier of a signer's account, its `state_len` (u16 LE), and the
/// key it is created with.
fn created_with<K: Key>(signer: &Vector<K>) -> (Address, [u8; 2], Vec<u8>) {
    let initialize = &signer.initialize(&Address::default()).unwrap()[0];
    let (state_len, key) = initialize.data[1..].split_first_chunk().unwrap();
    (initialize.accounts[3].pubkey, *state_len, key.to_vec())
}

/// What the account of `signer` holds after its header once it is complete:
/// the key, and what its verifier adds.
pub fn stored<K: Key>(mollusk: Mollusk, signer: &Vector<K>) -> Vec<u8> {
    created(mollusk, signer).0.data[VectorAccount::HEADER_LEN..].to_vec()
}

/// The account of `signer` once it is complete, and what that cost.
fn created<K: Key>(mut mollusk: Mollusk, signer: &Vector<K>) -> (Account, u64) {
    mollusk.compute_budget.compute_unit_limit = 1_400_000;
    let (verifier, ..) = created_with(signer);
    let (system_program, system_program_account) = keyed_account_for_system_program();
    let payer = outer_signer();
    let mut accounts = vec![
        (payer, Account::new(10_000_000_000, 0, &system_program)),
        (signer.address(), Account::default()),
        (system_program, system_program_account),
        (verifier, create_program_account_loader_v3(&verifier)),
    ];
    // Each in a transaction of its own: all of them may cost more than one
    // transaction gets.
    let mut units = 0;
    for initialize in signer.initialize(&payer).unwrap() {
        let result =
            mollusk.process_and_validate_instruction(&initialize, &accounts, &[Check::success()]);
        units += result.compute_units_consumed;
        accounts = result.resulting_accounts;
    }
    (accounts.swap_remove(1).1, units)
}

/// Length of the account that stores `identity` after its header.
pub fn account_len(identity: &[u8]) -> usize {
    VectorAccount::HEADER_LEN + identity.len()
}

/// Run `instructions` as one transaction and check its result. The
/// instructions sysvar then holds all of them with message-level flags, as
/// on a cluster; Mollusk's instruction chains give each instruction a sysvar
/// of its own. The fee payer is an account of none of the instructions and
/// is left out of the resulting accounts. So is every address a `Verify`
/// names that `accounts` does not have, such as the digest: an address where
/// no account is, which Mollusk still wants one for.
pub fn process_transaction<'a>(
    mollusk: &Mollusk,
    instructions: impl IntoIterator<Item = &'a Instruction>,
    accounts: &[(Address, Account)],
    checks: &[Check],
) -> TransactionResult {
    let instructions: Vec<Instruction> = instructions.into_iter().cloned().collect();
    let payer = outer_signer();
    let mut accounts = accounts.to_vec();
    let given = accounts.len();
    for instruction in instructions.iter().filter(|ix| ix.program_id != PROGRAM_ID) {
        for meta in &instruction.accounts {
            if accounts.iter().all(|(address, _)| *address != meta.pubkey) {
                accounts.push((meta.pubkey, Account::default()));
            }
        }
    }
    let unbacked: Vec<Address> = accounts[given..].iter().map(|(key, _)| *key).collect();
    accounts.push((payer, Account::new(10_000_000_000, 0, &Address::default())));
    let mut result = mollusk.process_and_validate_transaction_instructions(
        &instructions,
        &accounts,
        checks,
        Some(&payer),
    );
    result
        .resulting_accounts
        .retain(|(key, _)| *key != payer && !unbacked.contains(key));
    result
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

/// `account`, a vector account, holding `state_len`: the most bytes an
/// update writes over the start of its identity.
pub fn with_state_len(mut account: Account, state_len: u16) -> Account {
    account.data[STATE_LEN..STATE_LEN + 2].copy_from_slice(&state_len.to_le_bytes());
    account
}

/// Expected on-chain account data after a successful advance: the header
/// with `nonce = next_nonce` followed by the unchanged identity.
pub fn expected_advanced_data(
    next_nonce: [u8; 32],
    verifier: &Address,
    identity: &[u8],
    stored_identity: &[u8],
) -> Vec<u8> {
    let (vector, bump) = find_vector_pda(verifier, identity);
    let (_, system_bump) = find_system_pda(&vector);
    let [low, high] = (identity.len() as u16).to_le_bytes();
    [
        &next_nonce[..],
        &Sha256::digest([verifier.as_ref(), identity].concat()),
        verifier.as_ref(),
        &0u64.to_le_bytes(),
        &[bump, system_bump, low, high, 0, 0, 0, 0],
        stored_identity,
    ]
    .concat()
}

/// What `account` holds after `executed`, its one signer: the next nonce,
/// and the update its `Verify` carries over the start of the identity.
fn advanced(account: &Account, executed: &Executed) -> Vec<u8> {
    let mut data = account.data.clone();
    data[..32].copy_from_slice(&executed.digest);
    let state_len = u16::from_le_bytes([account.data[STATE_LEN], account.data[STATE_LEN + 1]]);
    let (updates, _) = split_verify(&executed.instructions[0].data, state_len).unwrap();
    let state = &mut data[VectorAccount::HEADER_LEN..][..usize::from(state_len)];
    updates.apply(state).unwrap();
    data
}

/// A key of the scheme under test, for the scenarios every verifier has to
/// support.
pub struct Scheme<'a, K: Key, S> {
    /// What the lines that print compute units call the scheme.
    pub name: &'a str,
    /// The key, as its SDK makes it for a client.
    pub key: K,
    /// The update each transaction it signs names.
    pub update: K::Update,
    /// Its private key's signature of a message.
    pub sign: S,
    /// A fresh Mollusk with Vector and the verifier loaded.
    pub mollusk: fn() -> Mollusk,
}

impl<K, S> Scheme<'_, K, S>
where
    K: Key + Clone + Send + Sync + 'static,
    K::Update: Clone,
    S: FnMut(&[u8]) -> Result<Vec<u8>, SignError>,
{
    /// The account of the key.
    fn signer(&self) -> Vector<K> {
        Vector::new(self.key.clone())
    }

    /// The key's vector account at `NONCE`, holding `extra` above its rent,
    /// and a mollusk with room for any scheme.
    fn vector(&self, extra: u64) -> (Mollusk, Address, Account) {
        let mut mollusk = (self.mollusk)();
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let (verifier, state_len, identity) = created_with(&self.signer());
        let stored = stored((self.mollusk)(), &self.signer());
        let rent = mollusk.sysvars.rent.minimum_balance(account_len(&stored));
        let account = with_state_len(
            build_vector_account(NONCE, &verifier, &identity, rent + extra, &stored),
            u16::from_le_bytes(state_len),
        );
        (mollusk, self.signer().address(), account)
    }

    /// Run `instructions` as the account at `NONCE`, then `after`.
    fn execute(&mut self, instructions: &[Instruction], after: &[Instruction]) -> Executed {
        let options = Options {
            after,
            ..NEVER_EXPIRES
        };
        let payer = outer_signer();
        let approval = (self.signer().at(NONCE, self.update.clone())).sign_with(&mut self.sign);
        execute(&mut [approval], &payer, instructions, &options).unwrap()
    }

    /// `Initialize` creates the account at the address of the verifier and
    /// the key, names the verifier and `state_len` in its header and stores
    /// the key as given, before what the verifier adds. Complete, it has a
    /// nonce. The verifier refuses another `state_len` than its scheme's:
    /// whoever creates the account cannot make a key that changes keep still,
    /// or the reverse.
    pub fn initialize(self) {
        let (verifier, state_len, identity) = created_with(&self.signer());
        let (account, units) = created((self.mollusk)(), &self.signer());
        assert_eq!(account.owner, PROGRAM_ID);
        assert_ne!(account.data[..32], [0; 32]);
        assert_eq!(&account.data[64..96], verifier.as_ref());
        assert_eq!(account.data[STATE_LEN..STATE_LEN + 2], state_len);
        assert!(account.data[VectorAccount::HEADER_LEN..].starts_with(&identity));
        println!("{} initialize: {units} CUs", self.name);

        let mut mollusk = (self.mollusk)();
        mollusk.compute_budget.compute_unit_limit = 1_400_000;
        let (system_program, system_program_account) = keyed_account_for_system_program();
        let payer = outer_signer();
        let mut initialize = self.signer().initialize(&payer).unwrap().swap_remove(0);
        initialize.data[1] ^= 1;
        let accounts = [
            (payer, Account::new(10_000_000_000, 0, &system_program)),
            (self.signer().address(), Account::default()),
            (system_program, system_program_account),
            (verifier, create_program_account_loader_v3(&verifier)),
        ];
        mollusk.process_and_validate_instruction(
            &initialize,
            &accounts,
            &[Check::err(ProgramError::InvalidAccountData)],
        );
    }

    /// `idl`, the verifier's `idl.json`, describes the `Verify` the SDK
    /// builds: for a key that changes as it signs, the number of its updates
    /// (`updateCount`), as a u8 first; then fields that are as long as the
    /// data, so a client generated from it builds the same bytes.
    pub fn verify_is_the_idls(mut self, idl: &str) {
        let idl: serde_json::Value = serde_json::from_str(idl).expect("an IDL");
        let [verify] = &idl["program"]["instructions"]
            .as_array()
            .expect("instructions")[..]
        else {
            panic!("the IDL has one instruction, Verify");
        };
        let size = |node: &serde_json::Value| -> usize {
            let number = |node: &serde_json::Value| match node["format"].as_str() {
                Some("u8") => 1,
                Some("u16") => 2,
                Some("u32") => 4,
                Some("u64") => 8,
                other => panic!("no size for {other:?}"),
            };
            match node["kind"].as_str() {
                Some("numberTypeNode") => number(node),
                Some("arrayTypeNode") => {
                    assert_eq!(node["count"]["kind"], "fixedCountNode");
                    node["count"]["value"].as_u64().unwrap() as usize * number(&node["item"])
                }
                other => panic!("no size for {other:?}"),
            }
        };
        // A key that changes as it signs leads with the number of its updates
        // (u8), then each one's offset, length and bytes. The `Verify` of one
        // that never changes is the signature alone.
        let executed = self.execute(&[], &[]);
        let data = &executed.instructions[0].data;
        let arguments = verify["arguments"].as_array().expect("arguments");
        let leads_with_updates = arguments[0]["name"] == "updateCount";
        assert_eq!(
            leads_with_updates,
            self.key.state_len() > 0,
            "{}",
            self.name
        );
        if leads_with_updates {
            assert_eq!(arguments[0]["type"]["format"], "u8");
        }
        let len: usize = arguments
            .iter()
            .map(|argument| size(&argument["type"]))
            .sum();
        assert_eq!(len, data.len(), "{}", self.name);
    }

    /// An advance with nothing around it moves the nonce to its digest.
    pub fn advance_empty(mut self) {
        let (mollusk, vector, account) = self.vector(0);
        let executed = self.execute(&[], &[]);
        let expected = advanced(&account, &executed);
        let result = process_transaction(
            &mollusk,
            &executed.instructions,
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

    /// The verifier refuses a signature of another digest or of another
    /// length, an account whose identity is not as long as it should be, and
    /// any but the one vector account of this verifier and identity: one not
    /// Vector's, or one that names another verifier. It takes an account
    /// after the digest, which the digest covers: `Advance` refuses one added
    /// after the signature.
    pub fn refusals(mut self) {
        let (mollusk, vector, account) = self.vector(0);
        let transaction = self.execute(&[], &[]).instructions;
        let verify = &transaction[0];

        let mut other_message = verify.clone();
        other_message.accounts[1].pubkey = Address::new_unique();
        let mut shorter = verify.clone();
        shorter.data.pop();
        let mut longer = verify.clone();
        longer.data.push(0);
        let mut more_accounts = verify.clone();
        more_accounts
            .accounts
            .push(AccountMeta::new_readonly(Address::new_unique(), false));
        for (verify, index, error) in [
            (other_message, 0, ProgramError::MissingRequiredSignature),
            (shorter, 0, ProgramError::InvalidInstructionData),
            (longer, 0, ProgramError::InvalidInstructionData),
            (more_accounts, 1, ProgramError::MissingRequiredSignature),
        ] {
            let transaction = [verify, transaction[1].clone()];
            let accounts = [(vector, account.clone())];
            let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
            assert_eq!(
                result.program_result,
                TransactionProgramResult::Failure(index, error)
            );
            assert_eq!(result.resulting_accounts, accounts);
        }

        let mut not_vectors = account.clone();
        not_vectors.owner = Address::new_unique();
        let mut of_another_verifier = account.clone();
        of_another_verifier.data[64..96].copy_from_slice(Address::new_unique().as_ref());
        for (account, error) in [
            (not_vectors, ProgramError::IllegalOwner),
            (of_another_verifier, ProgramError::InvalidAccountData),
        ] {
            let result = process_transaction(&mollusk, &transaction, &[(vector, account)], &[]);
            assert_eq!(
                result.program_result,
                TransactionProgramResult::Failure(0, error)
            );
        }

        // By 8, which keeps it aligned for the verifiers that read it in place.
        for len in [account.data.len() - 8, account.data.len() + 8] {
            let mut account = account.clone();
            account.data.resize(len, 0);
            let result = process_transaction(&mollusk, &transaction, &[(vector, account)], &[]);
            assert!(matches!(
                result.program_result,
                TransactionProgramResult::Failure(0, _)
            ));
        }
    }

    /// A `Close` run as the account sends every lamport to the receiver, and
    /// leaves the account empty and the System program's.
    pub fn close_via_advance(mut self) {
        let (mollusk, vector, account) = self.vector(0);
        let lamports = account.lamports;
        let eoa = Address::new_unique();
        let eoa_lamports = 10_000_000_000;

        process_transaction(
            &mollusk,
            &self
                .execute(&[create_close_instruction(&vector, &eoa)], &[])
                .instructions,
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
    pub fn withdraw_via_advance(mut self) {
        let (mollusk, vector, account) = self.vector(5_000_000);
        let lamports = account.lamports;
        let amount = 3_000_000;
        let eoa = Address::new_unique();
        let eoa_lamports = 10_000_000_000;

        process_transaction(
            &mollusk,
            &self
                .execute(&[create_withdraw_instruction(&vector, &eoa, amount)], &[])
                .instructions,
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
    pub fn round_trip_spl(mut self) {
        let (mut mollusk, vector, vector_account) = self.vector(0);
        token::add_program(&mut mollusk);

        let (token_program, token_program_account) = keyed_account();
        let (eoa, eoa_account) = (
            Address::new_unique(),
            Account::new(10_000_000_000, 0, &Address::default()),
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

        // The account hands the mint authority over, and the fee payer mints
        // and hands it back: one transaction, all of it signed.
        let executed = self.execute(&[pda_to_eoa_ix], &[mint_to_ix, eoa_to_pda_ix]);
        let expected_vector_data = advanced(&vector_account, &executed);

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

        let result = process_transaction(
            &mollusk,
            &executed.instructions,
            &accounts,
            &[
                Check::success(),
                Check::account(&vector).data(&expected_vector_data).build(),
                Check::account(&mint).data(&expected_mint_data).build(),
            ],
        );
        println!(
            "{} spl-round-trip: {} CUs",
            self.name, result.compute_units_consumed
        );
    }
}

/// `path`, the fixture a verifier's TypeScript package rebuilds byte for
/// byte: its key from `publicKey`, the account's address, its `initialize`,
/// and the instructions of `prepare` at [`NONCE`] finished with `signature`.
///
/// It is checked against what this SDK builds from the public key and the
/// signature it holds, and written anew, with a fresh key from `generate`
/// and its signature, when the environment sets `VECTOR_WRITE_FIXTURES`.
/// `update` goes to `at`, and `update_json` is the same as the TypeScript
/// `at` takes it, in JSON.
pub fn sdk_fixture<K: Key + Send + Sync + 'static>(
    path: &str,
    key: impl Fn(&[u8]) -> K,
    update: K::Update,
    update_json: &str,
    generate: impl FnOnce() -> (Vec<u8>, SignFn),
) {
    use serde_json::{json, Value};
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let unhex = |value: &Value| -> Vec<u8> {
        let s = value.as_str().expect("hex");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let write = std::env::var_os("VECTOR_WRITE_FIXTURES").is_some();
    let held = (!write).then(|| -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).expect(path)).expect("JSON")
    });
    let (public_key, mut sign) = match &held {
        Some(held) => {
            let signature = unhex(&held["signature"]);
            (
                unhex(&held["publicKey"]),
                Box::new(move |_: &[u8]| Ok(signature.clone())) as SignFn,
            )
        }
        None => generate(),
    };
    let fee_payer = Address::new_from_array([2; 32]);
    let account = Vector::new(key(&public_key));
    let approval = account.at(NONCE, update);
    let prepared = prepare(&[approval], &fee_payer, &[], &NEVER_EXPIRES).unwrap();
    let (digest, message) = (prepared.digest, prepared.messages[0].clone());
    let signature = sign(&message).unwrap();
    let instructions = prepared.finish(&[&signature]).unwrap();
    let instruction_json = |instruction: &Instruction| {
        json!({
            "programId": instruction.program_id.to_string(),
            "keys": instruction.accounts.iter().map(|meta| json!({
                "pubkey": meta.pubkey.to_string(),
                "isSigner": meta.is_signer,
                "isWritable": meta.is_writable,
            })).collect::<Vec<_>>(),
            "data": hex(&instruction.data),
        })
    };
    let key = account.key();
    let built = json!({
        "verifier": key.verifier().to_string(),
        "signatureLength": key.signature_len(),
        "identityLength": key.identity_len(),
        "stateLength": key.state_len(),
        "publicKey": hex(&public_key),
        "identity": hex(&key.identity()),
        "address": account.address().to_string(),
        "update": serde_json::from_str::<Value>(update_json).expect("JSON"),
        "nonce": hex(&NONCE),
        "feePayer": fee_payer.to_string(),
        "digest": hex(&digest),
        "message": hex(&message),
        "signature": hex(&signature),
        "initialize": account.initialize(&fee_payer).unwrap().iter().map(instruction_json).collect::<Vec<_>>(),
        "instructions": instructions.iter().map(instruction_json).collect::<Vec<_>>(),
    });
    match held {
        Some(held) => assert_eq!(built, held, "{path} is not what the SDK builds"),
        None => std::fs::write(path, serde_json::to_string_pretty(&built).unwrap() + "\n").unwrap(),
    }
}

/// What signs a message: a reference signer, or the fixture's signature.
pub type SignFn = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, SignError>>;
