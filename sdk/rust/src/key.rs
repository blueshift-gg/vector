//! A key of one verifier, its account, and its approval of a transaction.

use std::{error::Error, sync::Arc};

use pinocchio::account::MAX_PERMITTED_DATA_INCREASE;
use sha2::{Digest, Sha256};
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, Instruction};
use vector_interface::{signed, EXPAND_LEN};

use crate::{find_system_pda, find_vector_pda, VectorAccount, VectorInstruction, ID};

/// Whatever stopped a key from signing, or a transaction from being built.
pub type SignError = Box<dyn Error + Send + Sync>;

/// What a key that signs 32 bytes (XMSS, plain secp256k1) signs
/// for `digest`: the SHA-256 of [`signed`] of it.
pub fn signed_hash(digest: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(signed(digest)).into()
}

/// A public key of one verifier, as that verifier's SDK knows it: what the
/// account holds, and what its signatures look like. No private key.
///
/// Each verifier's SDK implements it for its keys, so the code that uses a
/// key never depends on the scheme.
pub trait Key {
    /// What names the update a signature writes, for a key that changes as it
    /// signs: the leaf that signs (XMSS). `()` for a key that never changes.
    type Update;

    /// The program that checks its signatures.
    fn verifier(&self) -> Address;

    /// What the account is created with: the key, as its verifier reads it.
    /// The account's address is that of the verifier and the identity.
    fn identity(&self) -> Vec<u8>;

    /// Length of the identity once its verifier has added to it: at least
    /// that of [`identity`](Self::identity), and with the header within the
    /// 10 MiB an account holds.
    fn identity_len(&self) -> usize {
        self.identity().len()
    }

    /// The most bytes of the identity, from its start, that an update writes,
    /// as its verifier requires: 0 for a key that never changes.
    fn state_len(&self) -> u16 {
        0
    }

    /// What a signature named by `update` writes over the start of the
    /// identity, as its verifier checks it. The digest covers it. An error
    /// for an update its verifier refuses: [`prepare`](crate::prepare)
    /// returns it, before anything is signed. [`at`](crate::Account::at)
    /// calls it once, and gives what it returns to [`updates`](Self::updates)
    /// and [`encode`](Self::encode). It and `updates` are pure in their input:
    /// the same `update` makes the same bytes. Where the verifier lets the
    /// signer choose the next state, the signer picks `update` or checks it:
    /// never take it from whoever coordinates the transaction.
    fn update(&self, update: &Self::Update) -> Result<Vec<u8>, SignError>;

    /// The updates a signature named by `update` writes over the state: each
    /// an offset in it and the bytes there, in order, none over another, all
    /// within [`state_len`](Self::state_len). The digest covers them, and the
    /// verifier checks the state they make. `bytes` is what
    /// [`update`](Self::update) returned for it. By default `bytes` over the
    /// start of the state, or none if it is empty.
    fn updates(
        &self,
        update: &Self::Update,
        bytes: &[u8],
    ) -> Result<Vec<(u16, Vec<u8>)>, SignError> {
        let _ = update;
        Ok(match bytes.is_empty() {
            true => vec![],
            false => vec![(0, bytes.to_vec())],
        })
    }

    /// Length of a signature as its `Verify` carries it: the digest covers it.
    fn signature_len(&self) -> usize;

    /// Accounts its verifier reads besides the vector account and the
    /// digest: its `Verify` lists them after those two, and the digest covers
    /// them. None by default.
    fn verify_accounts(&self) -> Vec<AccountMeta> {
        vec![]
    }

    /// What the private key signs for a transaction's `digest`.
    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        signed(digest).to_vec()
    }

    /// A signature of [`message`](Self::message) as its `Verify` carries it,
    /// after `update` ([`update`](Self::update)). An error for one that cannot
    /// be the key's there: [`execute`](crate::execute) checks each before the
    /// next key signs.
    fn encode(&self, update: &[u8], signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
        let _ = update;
        Ok(signature)
    }
}

/// What a transaction needs of a key, whatever its [`Key::Update`].
pub(crate) trait Signs {
    fn verifier(&self) -> Address;
    fn state_len(&self) -> u16;
    fn signature_len(&self) -> usize;
    fn verify_accounts(&self) -> Vec<AccountMeta>;
    fn message(&self, digest: &[u8; 32]) -> Vec<u8>;
    fn encode(&self, update: &[u8], signature: Vec<u8>) -> Result<Vec<u8>, SignError>;
}

impl<K: Key> Signs for K {
    fn verifier(&self) -> Address {
        Key::verifier(self)
    }
    fn state_len(&self) -> u16 {
        Key::state_len(self)
    }
    fn signature_len(&self) -> usize {
        Key::signature_len(self)
    }
    fn verify_accounts(&self) -> Vec<AccountMeta> {
        Key::verify_accounts(self)
    }
    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        Key::message(self, digest)
    }
    fn encode(&self, update: &[u8], signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
        Key::encode(self, update, signature)
    }
}

/// A vector account, and the key it holds.
#[derive(Clone)]
pub struct Account<K> {
    key: Arc<K>,
    address: Address,
    system_address: Address,
}

impl<K: Key> Account<K> {
    /// The account created with `key`.
    pub fn new(key: K) -> Self {
        let (address, _) = find_vector_pda(&key.verifier(), &key.identity());
        Self::from_address(address, key)
    }

    /// The account at `address`, which holds `key`: one that migrated to it
    /// keeps the address of its first key.
    pub fn from_address(address: Address, key: K) -> Self {
        Self {
            key: Arc::new(key),
            address,
            system_address: find_system_pda(&address).0,
        }
    }

    /// The key it holds.
    pub fn key(&self) -> &K {
        &self.key
    }

    /// The vector account: what holds the key, and signs for most programs.
    pub fn address(&self) -> Address {
        self.address
    }

    /// Its system account, for what only an account of the System program can
    /// do: System transfers, or paying for new accounts.
    pub fn system_address(&self) -> Address {
        self.system_address
    }

    /// Create the account, paid for by `payer`. One instruction for most
    /// verifiers. For one that adds to the key, as many as it takes, in one
    /// transaction or several: anyone can send the later ones.
    ///
    /// Accounts: `[payer, vector, system program, verifier]`. Data:
    /// `[VectorInstruction::Initialize, state_len (u16 LE), ...identity]`,
    /// the later ones without the identity.
    ///
    /// An error for a key whose [`identity_len`](Key::identity_len) is less
    /// than its identity's, or more than an account holds.
    pub fn initialize(&self, payer: &Address) -> Result<Vec<Instruction>, SignError> {
        create(payer, &self.address, &*self.key)
    }

    /// Move the account to `key`: a `Migrate`, which names it by its hash and
    /// which the account signs, then [`initialize`](Self::initialize) of `key`
    /// at this address. Run the first through [`execute`](crate::execute), as
    /// the current key. The others go after it
    /// ([`Options::after`](crate::Options)) or in other transactions, sent by
    /// anyone. `payer` signs the `Migrate` too, and tops up the rent of an
    /// identity under 32 bytes, which grows to hold the hash. Then
    /// [`from_address`](Self::from_address) of this address is the account.
    ///
    /// `key` does not sign here, so make sure that it can, and keep its bytes
    /// until the last lands: an account whose key is lost is lost. The
    /// address stays the first key's: once the account is closed, that key
    /// can create it again (see
    /// [`create_close_instruction`](crate::create_close_instruction)).
    pub fn migrate(&self, payer: &Address, key: &impl Key) -> Result<Vec<Instruction>, SignError> {
        let key_hash = Sha256::new()
            .chain_update(key.verifier())
            .chain_update(key.identity())
            .finalize();
        let migrate = Instruction {
            program_id: ID,
            accounts: vec![
                AccountMeta::new(self.address, true),
                AccountMeta::new_readonly(key.verifier(), false),
                AccountMeta::new(*payer, true),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data: [
                &[VectorInstruction::Migrate as u8][..],
                &key.state_len().to_le_bytes(),
                &key_hash,
            ]
            .concat(),
        };
        Ok([vec![migrate], create(payer, &self.address, key)?].concat())
    }

    /// Sign at `nonce`, the account's, with the update `update` names: `()`
    /// for a key that never changes.
    pub fn at(&self, nonce: [u8; 32], update: K::Update) -> Approval
    where
        K: Send + Sync + 'static,
    {
        let bytes = self.key.update(&update);
        let updates = match &bytes {
            Ok(bytes) => self.key.updates(&update, bytes),
            Err(_) => Ok(vec![]),
        };
        Approval {
            key: self.key.clone(),
            address: self.address,
            system_address: self.system_address,
            nonce,
            nonce_account: None,
            update: bytes,
            updates,
        }
    }
}

/// The System program.
pub(crate) const SYSTEM_PROGRAM: Address = address!("11111111111111111111111111111111");

/// The most data an account holds: `MAX_PERMITTED_DATA_LENGTH` of
/// solana-system-interface.
const MAX_ACCOUNT_LEN: usize = 10 * 1024 * 1024;

/// The instructions that store `key` in the account at `vector`.
fn create(
    payer: &Address,
    vector: &Address,
    key: &impl Key,
) -> Result<Vec<Instruction>, SignError> {
    let identity = key.identity();
    let first = Instruction {
        program_id: ID,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*vector, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(key.verifier(), false),
        ],
        data: [
            &[VectorInstruction::Initialize as u8][..],
            &key.state_len().to_le_bytes(),
            &identity,
        ]
        .concat(),
    };
    let mut later = first.clone();
    later.data.truncate(3);

    // Each `Initialize` asks the verifier at least once, then again while the
    // account can still grow by a whole `EXPAND_LEN`, and appends an answer
    // that fits; an account grows by `MAX_PERMITTED_DATA_INCREASE` bytes an
    // instruction. Every answer but the last is `EXPAND_LEN` bytes, and a
    // shorter one, nothing included, is the last.
    if !(identity.len()..=MAX_ACCOUNT_LEN - VectorAccount::HEADER_LEN).contains(&key.identity_len())
    {
        return Err(
            "identity_len is less than the identity's, or more than an account holds".into(),
        );
    }
    let whole = VectorAccount::HEADER_LEN + key.identity_len();
    let mut len = VectorAccount::HEADER_LEN + identity.len();
    let mut limit = MAX_PERMITTED_DATA_INCREASE;
    let mut instructions = vec![first];
    loop {
        loop {
            let answer = EXPAND_LEN.min(whole - len);
            if len + answer > limit {
                break;
            }
            len += answer;
            if answer < EXPAND_LEN {
                return Ok(instructions);
            }
            if len + EXPAND_LEN > limit {
                break;
            }
        }
        limit = len + MAX_PERMITTED_DATA_INCREASE;
        instructions.push(later.clone());
    }
}

type Sign<'a> = dyn FnMut(&[u8]) -> Result<Vec<u8>, SignError> + 'a;

/// One account's part in a transaction: its key, the nonce it signs at, and
/// the update its signature writes. What [`prepare`](crate::prepare) takes;
/// [`execute`](crate::execute) takes it with what signs: [`Approval::sign_with`].
pub struct Approval {
    pub(crate) key: Arc<dyn Signs + Send + Sync>,
    pub(crate) address: Address,
    pub(crate) system_address: Address,
    /// The vector account's own nonce.
    pub nonce: [u8; 32],
    /// The nonce account it signs over instead, if any, and that one's nonce.
    pub nonce_account: Option<(Address, [u8; 32])>,
    pub(crate) update: Result<Vec<u8>, SignError>,
    pub(crate) updates: Result<Vec<(u16, Vec<u8>)>, SignError>,
}

/// An [`Approval`] and what signs it: what [`execute`](crate::execute) takes.
pub struct Signing<'a> {
    pub approval: Approval,
    pub(crate) sign: Box<Sign<'a>>,
}

impl Approval {
    /// Signs with `sign`: the private key's signature of the bytes it is given
    /// ([`Key::message`]), as the key's library returns it.
    pub fn sign_with<'a>(
        self,
        sign: impl FnMut(&[u8]) -> Result<Vec<u8>, SignError> + 'a,
    ) -> Signing<'a> {
        Signing {
            approval: self,
            sign: Box::new(sign),
        }
    }

    /// The vector account.
    pub fn address(&self) -> Address {
        self.address
    }

    /// The update its signature writes: empty for one its key refused, which
    /// `prepare` refuses before anything reads this.
    pub(crate) fn update(&self) -> &[u8] {
        self.update.as_deref().unwrap_or_default()
    }

    /// The updates its signature writes: none for ones its key refused,
    /// which `prepare` refuses before anything reads this.
    pub(crate) fn updates(&self) -> &[(u16, Vec<u8>)] {
        self.updates.as_deref().unwrap_or_default()
    }
}
