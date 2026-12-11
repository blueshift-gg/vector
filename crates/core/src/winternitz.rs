//! DKKW25 one-time Winternitz, through its verifier program. Sign through
//! `solana_winternitz::SigningKey`: each key permits one signing attempt,
//! including failed salt sampling.

use solana_address::Address;

/// Winternitz. The identity is the first key, for good. The account stores
/// the key that signs next, and every advance carries the one after it as
/// its next key.
pub const WINTERNITZ: Address = vector_winternitz::ID;
