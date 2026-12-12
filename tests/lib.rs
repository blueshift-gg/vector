//! Mollusk-SBF integration tests for the Vector program and its verifiers.
//! One module per scheme; shared helpers live in [`common`],
//! and the keys of each scheme in [`keys`].

#[cfg(test)]
mod common;

#[cfg(test)]
mod keys;

#[cfg(test)]
mod ed25519;

#[cfg(test)]
mod eip191;

#[cfg(test)]
mod secp256k1;

#[cfg(test)]
mod secp256k1_edge;

#[cfg(test)]
mod falcon512;

#[cfg(test)]
mod mldsa44;

#[cfg(test)]
mod initialize;

#[cfg(test)]
mod schemes;

#[cfg(test)]
mod winternitz;

#[cfg(test)]
mod xmss;

#[cfg(test)]
mod rotation;

#[cfg(test)]
mod multi;

#[cfg(test)]
mod passthrough;

#[cfg(test)]
mod nonce;

#[cfg(test)]
mod hardening;

#[cfg(test)]
mod mutation;

#[cfg(test)]
mod vectors;
