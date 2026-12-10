//! The contract between the Vector program and a verifier program.
//!
//! An adapter account names a verifier: a program that checks a signature
//! scheme Vector does not check itself. The account's key signs as every
//! key does, and its part of the `Advance` carries the digest it signed:
//!
//! ```text
//! account:  header || verifier (32) || lengths (4) || identity
//! Advance:  ... || next_key || digest (32) || signature || ...
//! Verify:   state (u16) || instruction (u16) || entry (u16)
//! ```
//!
//! `Verify` is the verifier's one instruction, with the vector account and
//! the instructions sysvar as its first accounts. It reads the lengths and
//! the identity at `state` in the account, the entry at `entry` in the data
//! of the transaction's instruction `instruction`, and fails unless
//! `signature` is the identity's over [`signed`] of `digest` and the identity
//! may become `next_key`. It writes nothing.
//!
//! `Advance` checks the rest: that the instruction before it is this
//! `Verify`, of the account's verifier, and that `digest` is the one this
//! transaction makes. Both land or neither does.
#![no_std]

/// What every signature starts with. A key signs `vector:` and then the
/// digest, never the digest alone, so a signature made for some other
/// purpose over 32 bytes (a login challenge, say) is not an authorization.
pub const SIGNED_PREFIX: &[u8; 7] = b"vector:";

/// Length of [`signed`]: the prefix, then the digest.
pub const SIGNED_LEN: usize = SIGNED_PREFIX.len() + 32;

/// What a key signs for `digest`: `"vector:" || digest`. A scheme that signs a
/// fixed 32 bytes signs its SHA-256.
pub fn signed(digest: &[u8; 32]) -> [u8; SIGNED_LEN] {
    let mut signed = [0; SIGNED_LEN];
    signed[..SIGNED_PREFIX.len()].copy_from_slice(SIGNED_PREFIX);
    signed[SIGNED_PREFIX.len()..].copy_from_slice(digest);
    signed
}

/// The lengths of a verifier's next key and signature, as an adapter account
/// stores them before its identity (two u16 LE). `next_key` is 0 for a
/// scheme whose identity never changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lengths {
    pub next_key: usize,
    pub signature: usize,
}

impl Lengths {
    pub const LEN: usize = 4;

    /// The lengths at the front of `state`, and the identity after them.
    pub fn split(state: &[u8]) -> Option<(Self, &[u8])> {
        let ([n0, n1, s0, s1], identity) = state.split_first_chunk()?;
        let lengths = Self {
            next_key: u16::from_le_bytes([*n0, *n1]).into(),
            signature: u16::from_le_bytes([*s0, *s1]).into(),
        };
        Some((lengths, identity))
    }

    /// As an account stores them. A length over `u16::MAX` has no encoding.
    pub fn to_bytes(self) -> Option<[u8; Self::LEN]> {
        let [n0, n1] = u16::try_from(self.next_key).ok()?.to_le_bytes();
        let [s0, s1] = u16::try_from(self.signature).ok()?.to_le_bytes();
        Some([n0, n1, s0, s1])
    }
}

/// One adapter signer's part of an `Advance`'s data.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// What the identity becomes; empty for one that never changes. The
    /// digest covers it.
    pub next_key: &'a [u8],
    /// What the signature is over, behind [`SIGNED_PREFIX`].
    pub digest: &'a [u8; 32],
    pub signature: &'a [u8],
}

impl<'a> Entry<'a> {
    /// Take an entry of `lengths` off the front of `data`.
    pub fn take(data: &mut &'a [u8], lengths: Lengths) -> Option<Self> {
        let (next_key, rest) = data.split_at_checked(lengths.next_key)?;
        let (digest, rest) = rest.split_first_chunk()?;
        let (signature, rest) = rest.split_at_checked(lengths.signature)?;
        *data = rest;
        Some(Self {
            next_key,
            digest,
            signature,
        })
    }
}

/// The data of a `Verify` instruction: where its signer's bytes are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pointer {
    /// Offset of the lengths and identity in the vector account.
    pub state: u16,
    /// Index of the `Advance` in the transaction.
    pub instruction: u16,
    /// Offset of the signer's [`Entry`] in that instruction's data.
    pub entry: u16,
}

impl Pointer {
    pub const LEN: usize = 6;

    pub fn to_bytes(self) -> [u8; Self::LEN] {
        let [[s0, s1], [i0, i1], [e0, e1]] =
            [self.state, self.instruction, self.entry].map(u16::to_le_bytes);
        [s0, s1, i0, i1, e0, e1]
    }

    /// The pointer at the front of `data`. A verifier may take more after it.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        let [s0, s1, i0, i1, e0, e1] = *data.first_chunk()?;
        Some(Self {
            state: u16::from_le_bytes([s0, s1]),
            instruction: u16::from_le_bytes([i0, i1]),
            entry: u16::from_le_bytes([e0, e1]),
        })
    }
}
