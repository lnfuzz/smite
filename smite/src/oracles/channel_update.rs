//! BOLT 7 `channel_update` oracle, for updates the target sends about its
//! channels with us.

use super::Oracle;
use crate::bolt::{CHAIN_HASH_SIZE, ChannelUpdate};
use crate::channel_state::ChannelState;
use crate::violation::Violation;

use bitcoin::secp256k1::PublicKey;

/// `must_be_one` bit of `message_flags`.
const MUST_BE_ONE: u8 = 1 << 0;
/// `direction` bit of `channel_flags`.
const DIRECTION: u8 = 1 << 0;

/// Context for `ChannelUpdateOracle`
pub struct ChannelUpdateContext<'a> {
    /// The `channel_update` received from the target.
    pub channel_update: &'a ChannelUpdate,
    /// The channel whose real `short_channel_id`, or an alias we sent for it,
    /// the update names, or `None` if it names no tracked channel.
    pub channel: Option<&'a ChannelState>,
    /// The target's node pubkey, which must sign the update.
    pub target_pubkey: PublicKey,
    /// Our node pubkey, the other end of the channel.
    pub local_pubkey: PublicKey,
    /// Hash of the chain the channel was opened on.
    pub chain_hash: [u8; CHAIN_HASH_SIZE],
}

/// Checks whether a received `channel_update` satisfies the BOLT 7 requirements
/// on its origin node.
pub struct ChannelUpdateOracle;

impl Oracle<ChannelUpdateContext<'_>> for ChannelUpdateOracle {
    fn evaluate(&self, context: &ChannelUpdateContext<'_>) -> Result<(), Violation> {
        let update = context.channel_update;
        let fail = |reason: String| {
            Err(Violation::InvalidChannelUpdate(
                update.short_channel_id,
                reason,
            ))
        };

        // BOLT 7: "MUST set `signature` to the signature of the double-SHA256
        // of the entire remaining packet after `signature`, using its own
        // `node_id`."
        if !update.verify(&context.target_pubkey) {
            return fail("signature is not valid for the target's node_id".to_string());
        }

        // BOLT 7: "MUST set `chain_hash` AND `short_channel_id` to match the
        // 32-byte hash AND 8-byte channel ID that uniquely identifies the
        // channel specified in the `channel_announcement` message."
        if update.chain_hash != context.chain_hash {
            return fail(format!(
                "chain_hash {} does not match the expected chain_hash {}",
                hex::encode(update.chain_hash),
                hex::encode(context.chain_hash),
            ));
        }

        // BOLT 7, for updates to the channel peer: "MUST set the
        // `short_channel_id` to either an `alias` it has received from the
        // peer, or the real channel `short_channel_id`." The executor resolves
        // the update's `short_channel_id` to a tracked channel, if any.
        let Some(channel) = context.channel else {
            return fail(format!(
                "short_channel_id {} is neither an alias we sent nor the real short_channel_id of a tracked channel",
                update.short_channel_id,
            ));
        };

        // BOLT 7 `message_flags` table: bit 0 is `must_be_one`, which
        // historically signaled the now mandatory `htlc_maximum_msat`.
        if update.message_flags & MUST_BE_ONE == 0 {
            return fail("must_be_one bit of message_flags is not set".to_string());
        }

        // BOLT 7: "if the origin node is `node_id_1` in the message: MUST set
        // the `direction` bit of `channel_flags` to 0. otherwise: MUST set the
        // `direction` bit of `channel_flags` to 1." `node_id_1` is "the
        // lexicographically-lesser of the two compressed keys".
        let target_is_node_1 = context.target_pubkey.serialize() < context.local_pubkey.serialize();
        let expected_direction = u8::from(!target_is_node_1);
        let direction = update.channel_flags & DIRECTION;
        if direction != expected_direction {
            return fail(format!(
                "direction bit is {direction} but the target is node_id_{}",
                expected_direction + 1,
            ));
        }

        // BOLT 7, on `htlc_maximum_msat`: "MUST set this to greater than or
        // equal to `htlc_minimum_msat`."
        if update.htlc_minimum_msat > update.htlc_maximum_msat {
            return fail(format!(
                "htlc_minimum_msat {} exceeds htlc_maximum_msat {}",
                update.htlc_minimum_msat, update.htlc_maximum_msat,
            ));
        }

        // BOLT 7, on `htlc_maximum_msat`: "MUST set this to less than or equal
        // to the channel capacity."
        let capacity_msat = channel.config.funding_satoshis.saturating_mul(1000);
        if update.htlc_maximum_msat > capacity_msat {
            return fail(format!(
                "htlc_maximum_msat {} exceeds the channel capacity of {capacity_msat} msat",
                update.htlc_maximum_msat,
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bolt::{Features, REGTEST_CHAIN_HASH, ShortChannelId};
    use crate::channel_tx::{ChannelConfig, ChannelPartyConfig, HolderIdentity, Side};
    use bitcoin::OutPoint;
    use bitcoin::secp256k1::ecdsa::Signature;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};

    /// Funding amount of the tracked channel.
    const FUNDING_SATOSHIS: u64 = 10_000_000;

    /// Capacity of the tracked channel in millisatoshi.
    const CAPACITY_MSAT: u64 = FUNDING_SATOSHIS * 1000;

    fn secret_key(seed: u8) -> SecretKey {
        SecretKey::from_slice(&[seed; 32]).expect("valid secret key")
    }

    fn pubkey(seed: u8) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &secret_key(seed))
    }

    /// Returns the seeds of the target's and our node keys, such that the
    /// target is `node_id_1` if `target_is_node_1`, and `node_id_2` otherwise.
    fn node_seeds(target_is_node_1: bool) -> (u8, u8) {
        let (lesser, greater) = if pubkey(1).serialize() < pubkey(2).serialize() {
            (1, 2)
        } else {
            (2, 1)
        };
        if target_is_node_1 {
            (lesser, greater)
        } else {
            (greater, lesser)
        }
    }

    /// Tracked channel state for testing: announced and funded with
    /// [`FUNDING_SATOSHIS`].
    fn channel_state() -> ChannelState {
        let pkey1 = pubkey(3);
        let pkey2 = pubkey(4);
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
            funding_satoshis: FUNDING_SATOSHIS,
            channel_type: Features::from_bits(&[Features::OPTION_STATIC_REMOTEKEY]),
            opener: party(pkey1),
            acceptor: party(pkey2),
            minimum_depth: 6,
            announce_channel: true,
        };
        let commitments = config
            .new_initial_commitments(3_000_000_000, 15_000, pkey1, pkey2)
            .expect("valid initial commitments");
        let holder = HolderIdentity {
            side: Side::Opener,
            funding_privkey: secret_key(3),
            htlc_basepoint_privkey: secret_key(3),
        };

        let mut state = ChannelState::new(config, holder, commitments, true, false, false);
        state.funding_signed_received = true;
        state
    }

    /// Oracle inputs for testing. Defaults to a conforming `channel_update`
    /// from the target as `node_id_1`, signed by the target when evaluated.
    struct OracleInputs {
        channel_update: ChannelUpdate,
        channel: Option<ChannelState>,
        target_seed: u8,
        local_seed: u8,
        chain_hash: [u8; CHAIN_HASH_SIZE],
        /// Whether to sign `channel_update` with the target's node key before
        /// evaluating it, so tests editing fields keep a valid signature.
        sign: bool,
    }

    impl Default for OracleInputs {
        fn default() -> Self {
            let (target_seed, local_seed) = node_seeds(true);
            Self {
                channel_update: ChannelUpdate {
                    signature: Signature::from_compact(&[0; 64]).expect("zero signature parses"),
                    chain_hash: REGTEST_CHAIN_HASH,
                    short_channel_id: ShortChannelId::new(800_000, 1, 0),
                    timestamp: 1_715_000_000,
                    message_flags: MUST_BE_ONE,
                    channel_flags: 0,
                    cltv_expiry_delta: 144,
                    htlc_minimum_msat: 1_000,
                    fee_base_msat: 1_000,
                    fee_proportional_millionths: 100,
                    htlc_maximum_msat: CAPACITY_MSAT / 2,
                    extra: Vec::new(),
                },
                channel: Some(channel_state()),
                target_seed,
                local_seed,
                chain_hash: REGTEST_CHAIN_HASH,
                sign: true,
            }
        }
    }

    impl OracleInputs {
        /// Inputs whose target is `node_id_2`, with the `direction` bit set
        /// to match.
        fn target_as_node_2() -> Self {
            let (target_seed, local_seed) = node_seeds(false);
            let mut inputs = Self {
                target_seed,
                local_seed,
                ..Self::default()
            };
            inputs.channel_update.channel_flags = DIRECTION;
            inputs
        }

        fn evaluate(&self) -> Result<(), Violation> {
            let mut channel_update = self.channel_update.clone();
            if self.sign {
                channel_update.sign(&secret_key(self.target_seed));
            }
            ChannelUpdateOracle.evaluate(&ChannelUpdateContext {
                channel_update: &channel_update,
                channel: self.channel.as_ref(),
                target_pubkey: pubkey(self.target_seed),
                local_pubkey: pubkey(self.local_seed),
                chain_hash: self.chain_hash,
            })
        }
    }

    #[track_caller]
    fn assert_pass(inputs: &OracleInputs) {
        if let Err(err) = inputs.evaluate() {
            panic!("expected pass, got: {err}");
        }
    }

    #[track_caller]
    fn assert_fail(inputs: &OracleInputs, expected: &str) {
        match inputs.evaluate() {
            Err(Violation::InvalidChannelUpdate(scid, reason)) => {
                assert_eq!(inputs.channel_update.short_channel_id, scid);
                assert!(
                    reason.contains(expected),
                    "unexpected failure reason: {reason}"
                );
            }
            other => panic!("expected failure: {expected}, got: {other:?}"),
        }
    }

    #[test]
    fn conforming_channel_update_passes() {
        assert_pass(&OracleInputs::default());
    }

    #[test]
    fn signature_by_another_key_fails() {
        let mut inputs = OracleInputs {
            sign: false,
            ..OracleInputs::default()
        };
        inputs.channel_update.sign(&secret_key(inputs.local_seed));

        assert_fail(&inputs, "signature is not valid for the target's node_id");
    }

    #[test]
    fn field_changed_after_signing_fails() {
        let mut inputs = OracleInputs {
            sign: false,
            ..OracleInputs::default()
        };
        inputs.channel_update.sign(&secret_key(inputs.target_seed));
        inputs.channel_update.fee_base_msat += 1;

        assert_fail(&inputs, "signature is not valid for the target's node_id");
    }

    #[test]
    fn wrong_chain_hash_fails() {
        let mut inputs = OracleInputs::default();
        inputs.channel_update.chain_hash = [0xab; CHAIN_HASH_SIZE];

        assert_fail(
            &inputs,
            &format!(
                "chain_hash {} does not match the expected chain_hash {}",
                "ab".repeat(CHAIN_HASH_SIZE),
                hex::encode(REGTEST_CHAIN_HASH),
            ),
        );
    }

    #[test]
    fn unknown_short_channel_id_fails() {
        let inputs = OracleInputs {
            channel: None,
            ..OracleInputs::default()
        };

        assert_fail(
            &inputs,
            &format!(
                "short_channel_id {} is neither an alias we sent nor the real short_channel_id of a tracked channel",
                inputs.channel_update.short_channel_id,
            ),
        );
    }

    #[test]
    fn must_be_one_unset_fails() {
        let mut inputs = OracleInputs::default();
        inputs.channel_update.message_flags = 0;

        assert_fail(&inputs, "must_be_one bit of message_flags is not set");
    }

    #[test]
    fn target_as_node_2_with_direction_one_passes() {
        assert_pass(&OracleInputs::target_as_node_2());
    }

    #[test]
    fn target_as_node_1_with_direction_one_fails() {
        let mut inputs = OracleInputs::default();
        inputs.channel_update.channel_flags = DIRECTION;

        assert_fail(&inputs, "direction bit is 1 but the target is node_id_1");
    }

    #[test]
    fn target_as_node_2_with_direction_zero_fails() {
        let mut inputs = OracleInputs::target_as_node_2();
        inputs.channel_update.channel_flags = 0;

        assert_fail(&inputs, "direction bit is 0 but the target is node_id_2");
    }

    #[test]
    fn disable_bit_does_not_affect_direction() {
        let mut inputs = OracleInputs::default();
        inputs.channel_update.channel_flags = 1 << 1;

        assert_pass(&inputs);
    }

    #[test]
    fn htlc_minimum_equal_to_maximum_passes() {
        let mut inputs = OracleInputs::default();
        inputs.channel_update.htlc_minimum_msat = inputs.channel_update.htlc_maximum_msat;

        assert_pass(&inputs);
    }

    #[test]
    fn htlc_minimum_above_maximum_fails() {
        let mut inputs = OracleInputs::default();
        inputs.channel_update.htlc_minimum_msat = inputs.channel_update.htlc_maximum_msat + 1;

        assert_fail(
            &inputs,
            &format!(
                "htlc_minimum_msat {} exceeds htlc_maximum_msat {}",
                inputs.channel_update.htlc_minimum_msat, inputs.channel_update.htlc_maximum_msat,
            ),
        );
    }

    #[test]
    fn htlc_maximum_equal_to_capacity_passes() {
        let mut inputs = OracleInputs::default();
        inputs.channel_update.htlc_maximum_msat = CAPACITY_MSAT;

        assert_pass(&inputs);
    }

    #[test]
    fn htlc_maximum_above_capacity_fails() {
        let mut inputs = OracleInputs::default();
        inputs.channel_update.htlc_maximum_msat = CAPACITY_MSAT + 1;

        assert_fail(
            &inputs,
            &format!(
                "htlc_maximum_msat {} exceeds the channel capacity of {CAPACITY_MSAT} msat",
                CAPACITY_MSAT + 1,
            ),
        );
    }
}
