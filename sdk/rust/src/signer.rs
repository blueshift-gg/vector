//! A key, and the account it controls.

use std::error::Error;

use pinocchio::account::MAX_PERMITTED_DATA_INCREASE;
use sha2::{Digest, Sha256};
use solana_address::{address, Address};
use solana_instruction::{AccountMeta, Instruction};
use vector_interface::{signed, EXPAND_LEN};

use crate::{find_system_pda, find_vector_pda, Approval, VectorAccount, VectorInstruction, ID};

/// Whatever stopped a key from signing, or a transaction from being built.
pub type SignError = Box<dyn Error + Send + Sync>;

/// What a key that signs 32 bytes (Winternitz, XMSS, plain secp256k1) signs
/// for `digest`: the SHA-256 of [`signed`] of it.
pub fn signed_hash(digest: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(signed(digest)).into()
}

type Sign<'a> = dyn FnMut(&[u8; 32]) -> Result<Vec<u8>, SignError> + 'a;

/// A key that controls a vector account, whatever its verifier.
///
/// The SDK of each verifier makes one from a public key and a function that
/// signs bytes, so the code that uses it never depends on the scheme.
pub struct VectorSigner<'a> {
    pub(crate) verifier: Address,
    mutable_len: u16,
    pub(crate) update: Vec<u8>,
    identity: Vec<u8>,
    identity_len: usize,
    pub(crate) signature_len: usize,
    address: Address,
    system_address: Address,
    sign: Box<Sign<'a>>,
}

impl<'a> VectorSigner<'a> {
    /// The key `identity`, as its verifier reads it, of the account created
    /// with it. `sign` signs a transaction's digest, as the verifier checks
    /// it: most are over [`signed`] of it. Its signatures are
    /// `signature_len` bytes: the digest covers that length.
    pub fn new(
        verifier: Address,
        identity: &[u8],
        signature_len: usize,
        sign: impl FnMut(&[u8; 32]) -> Result<Vec<u8>, SignError> + 'a,
    ) -> Self {
        let (address, _) = find_vector_pda(&verifier, identity);
        Self {
            verifier,
            mutable_len: 0,
            update: vec![],
            identity: identity.to_vec(),
            identity_len: identity.len(),
            signature_len,
            address,
            system_address: find_system_pda(&address).0,
            sign: Box::new(sign),
        }
    }

    /// For a verifier that adds to the key as the account is created: the
    /// length of the key and all it adds.
    pub fn with_identity_len(mut self, identity_len: usize) -> Self {
        self.identity_len = identity_len;
        self
    }

    /// For a key that changes as it signs (see `vector_interface`): the
    /// most bytes of the identity, from its start, that an update writes, as
    /// its verifier requires.
    pub fn with_mutable_len(mut self, mutable_len: u16) -> Self {
        self.mutable_len = mutable_len;
        self
    }

    /// What the next transaction writes over the start of the identity, as
    /// its verifier checks it: the hash of the next key, say. A key with an
    /// update signs last.
    pub fn with_update(mut self, update: Vec<u8>) -> Self {
        self.update = update;
        self
    }

    /// For a key that an account migrated to: the address of that account,
    /// which is still that of its first key.
    pub fn with_address(mut self, vector: Address) -> Self {
        self.address = vector;
        self.system_address = find_system_pda(&vector).0;
        self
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
    /// `[VectorInstruction::Initialize, mutable_len (u16 LE), ...identity]`,
    /// the later ones without the identity.
    pub fn initialize(&self, payer: &Address) -> Vec<Instruction> {
        let first = Instruction {
            program_id: ID,
            accounts: vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(self.address, false),
                AccountMeta::new_readonly(address!("11111111111111111111111111111111"), false),
                AccountMeta::new_readonly(self.verifier, false),
            ],
            data: [
                &[VectorInstruction::Initialize as u8][..],
                &self.mutable_len.to_le_bytes(),
                &self.identity,
            ]
            .concat(),
        };
        let mut later = first.clone();
        later.data.truncate(3);

        // `Initialize` appends what the verifier returns, a whole `EXPAND_LEN`
        // at a time, while the account can still grow by one, and an account
        // grows by `MAX_PERMITTED_DATA_INCREASE` bytes an instruction.
        let whole = VectorAccount::HEADER_LEN + self.identity_len;
        let mut len = VectorAccount::HEADER_LEN + self.identity.len();
        let mut limit = MAX_PERMITTED_DATA_INCREASE;
        let mut instructions = vec![first];
        loop {
            while len + EXPAND_LEN <= limit {
                if len == whole {
                    return instructions;
                }
                len = whole.min(len + EXPAND_LEN);
            }
            limit = len + MAX_PERMITTED_DATA_INCREASE;
            instructions.push(later.clone());
        }
    }

    /// Migrate the account at this signer's [address](Self::with_address) to
    /// this key: [`initialize`](Self::initialize), but the first instruction is
    /// a `Migrate`, which the account signs. Run that one through
    /// [`execute`](crate::execute), as the current key. The later ones, if any,
    /// go after it ([`Options::after`](crate::Options)) or in other
    /// transactions.
    ///
    /// This key does not sign, so make sure that it can: an account whose key
    /// is lost is lost.
    pub fn migrate(&self, payer: &Address) -> Vec<Instruction> {
        let mut instructions = self.initialize(payer);
        instructions[0].data[0] = VectorInstruction::Migrate as u8;
        instructions[0].accounts[1].is_signer = true;
        instructions
    }

    /// Sign a transaction's digest: the signature as the verifier reads it.
    pub fn sign(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        (self.sign)(digest)
    }

    /// Sign at `nonce`, the account's.
    pub fn at(&mut self, nonce: [u8; 32]) -> Approval<'_, 'a> {
        Approval {
            signer: self,
            nonce,
            nonce_account: None,
        }
    }
}
