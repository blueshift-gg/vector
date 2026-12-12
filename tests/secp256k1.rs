//! Plain secp256k1 ECDSA tests.

use crate::common::{signing_key, Key};
use crate::keys::{secp256k1_compressed_pubkey, sign_message_secp256k1, SECP256K1};

/// The scenarios every scheme shares, with the suite's secp256k1 key.
fn with_key(run: impl FnOnce(Key)) {
    let key = signing_key();
    run(Key {
        name: "secp256k1",
        verifier: &SECP256K1,
        identity: &secp256k1_compressed_pubkey(&key),
        sign: &|message| sign_message_secp256k1(&key, message).to_vec(),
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
