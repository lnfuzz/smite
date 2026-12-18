//! Fixtures shared by the crate's unit tests.

use crate::bolt::Features;
use crate::channel_state::ChannelState;
use crate::channel_tx::{ChannelConfig, ChannelPartyConfig, HolderIdentity, Side};
use bitcoin::OutPoint;
use bitcoin::opcodes::all::{
    OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_PUSHBYTES_0, OP_PUSHBYTES_20,
    OP_PUSHBYTES_32, OP_PUSHNUM_1, OP_RETURN,
};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

/// `minimum_depth` of the channel built by [`channel_state`].
pub const MINIMUM_DEPTH: u32 = 6;

pub fn secret_key(seed: u8) -> SecretKey {
    SecretKey::from_slice(&[seed; 32]).expect("valid secret key")
}

pub fn pubkey(seed: u8) -> PublicKey {
    PublicKey::from_secret_key(&Secp256k1::new(), &secret_key(seed))
}

/// Channel state after we sent `funding_created` as the opener, holding the
/// keys of [`secret_key`] 1, with the acceptor holding those of 2.
pub fn channel_state() -> ChannelState {
    let pkey1 = pubkey(1);
    let pkey2 = pubkey(2);
    let party = |key| ChannelPartyConfig {
        funding_pubkey: key,
        payment_basepoint: key,
        revocation_basepoint: key,
        delayed_payment_basepoint: key,
        htlc_basepoint: key,
        dust_limit_satoshis: 546,
        to_self_delay: 144,
    };

    let config = ChannelConfig {
        funding_outpoint: OutPoint::null(),
        funding_satoshis: 10_000_000,
        channel_type: Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
        opener: party(pkey1),
        acceptor: party(pkey2),
        minimum_depth: MINIMUM_DEPTH,
        announce_channel: false,
    };
    let commitments = config
        .new_initial_commitments(3_000_000_000, 15_000, pkey1, pkey2)
        .expect("valid initial commitments");
    let holder = HolderIdentity {
        side: Side::Opener,
        funding_privkey: secret_key(1),
        htlc_basepoint_privkey: secret_key(1),
    };

    ChannelState::new(config, holder, commitments, true, false, false)
}

/// [`channel_state`] after the target's `funding_signed` was received.
pub fn funded_channel_state() -> ChannelState {
    let mut state = channel_state();
    state.funding_signed_received = true;
    state
}

pub fn p2pkh() -> Vec<u8> {
    let mut spk = vec![OP_DUP.to_u8(), OP_HASH160.to_u8(), OP_PUSHBYTES_20.to_u8()];
    spk.extend_from_slice(&[0x11; 20]);
    spk.extend_from_slice(&[OP_EQUALVERIFY.to_u8(), OP_CHECKSIG.to_u8()]);
    spk
}

pub fn p2sh() -> Vec<u8> {
    let mut spk = vec![OP_HASH160.to_u8(), OP_PUSHBYTES_20.to_u8()];
    spk.extend_from_slice(&[0x22; 20]);
    spk.push(OP_EQUAL.to_u8());
    spk
}

pub fn p2wpkh() -> Vec<u8> {
    let mut spk = vec![OP_PUSHBYTES_0.to_u8(), OP_PUSHBYTES_20.to_u8()];
    spk.extend_from_slice(&[0x33; 20]);
    spk
}

pub fn p2wsh() -> Vec<u8> {
    let mut spk = vec![OP_PUSHBYTES_0.to_u8(), OP_PUSHBYTES_32.to_u8()];
    spk.extend_from_slice(&[0x44; 32]);
    spk
}

/// A witness v1 program, standard only with `option_shutdown_anysegwit`.
pub fn anysegwit() -> Vec<u8> {
    let mut spk = vec![OP_PUSHNUM_1.to_u8(), 32];
    spk.extend_from_slice(&[0x00; 32]);
    spk
}

/// An `OP_RETURN` output, standard only with `option_simple_close`.
pub fn simple_close() -> Vec<u8> {
    let mut spk = vec![OP_RETURN.to_u8(), 6];
    spk.extend_from_slice(&[0xab; 6]);
    spk
}
