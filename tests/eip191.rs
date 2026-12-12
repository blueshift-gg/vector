//! EIP-191 (Ethereum-style secp256k1) tests.

use crate::common::{signing_key, Key};
use crate::keys::{eip191_eth_address, sign_message_eip191, EIP191};

/// The scenarios every scheme shares, with the suite's secp256k1 key.
fn with_key(run: impl FnOnce(Key)) {
    let key = signing_key();
    run(Key {
        name: "eip191",
        verifier: &EIP191,
        identity: &eip191_eth_address(&key),
        sign: &|message| sign_message_eip191(&key, message).to_vec(),
    });
}

#[test]
fn initialize() {
    with_key(|key| key.initialize());
}

#[test]
fn advance_empty() {
    with_key(|key| key.advance_empty());
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    with_key(|key| key.round_trip_spl());
}

#[test]
fn close_via_advance() {
    with_key(|key| key.close_via_advance());
}

#[test]
fn withdraw_via_advance() {
    with_key(|key| key.withdraw_via_advance());
}
