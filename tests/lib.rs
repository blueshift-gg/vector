//! Tests of the Vector program, in Mollusk, with real verifiers: the builds
//! in `verifiers/`. What a verifier accepts and refuses is tested in its own
//! repository.

#[cfg(test)]
mod common;

#[cfg(test)]
mod keys;

#[cfg(test)]
mod initialize;

#[cfg(test)]
mod schemes;

#[cfg(test)]
mod rotation;

#[cfg(test)]
mod migrate;

#[cfg(test)]
mod multi;

#[cfg(test)]
mod mixed;

#[cfg(test)]
mod passthrough;

#[cfg(test)]
mod reentry;

#[cfg(test)]
mod nonce;

#[cfg(test)]
mod execute;

#[cfg(test)]
mod advance;

#[cfg(test)]
mod mutation;

#[cfg(test)]
mod vectors;
