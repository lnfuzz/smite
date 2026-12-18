//! Fixtures shared by the crate's unit tests.

use crate::bolt::Features;
use crate::channel_state::ChannelState;
use crate::channel_tx::{ChannelConfig, ChannelPartyConfig, HolderIdentity, Side};
use bitcoin::OutPoint;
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
