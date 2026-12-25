//! BOLT 7 `announcement_signatures` oracle, for the channel announcement flow.

use super::Oracle;
use crate::bolt::{AnnouncementSignatures, CHAIN_HASH_SIZE, ChannelAnnouncement, ShortChannelId};
use crate::channel_state::ChannelState;
use crate::violation::Violation;

use bitcoin::secp256k1::{PublicKey, Secp256k1};

/// BOLT 7 gives no number for sending, but nodes only relay a channel after 6.
const ANNOUNCEMENT_DEPTH: u32 = 6;

/// Context for `AnnouncementSignaturesOracle`
pub struct AnnouncementSignaturesContext<'a> {
    /// The `announcement_signatures` received from the peer.
    pub announcement_signatures: &'a AnnouncementSignatures,
    /// The channel it belongs to, or `None` if no channel is tracked for it.
    pub channel: Option<&'a ChannelState>,
    /// The target's node pubkey.
    pub target_pubkey: PublicKey,
    /// Our node pubkey.
    pub local_pubkey: PublicKey,
    /// Hash of the chain the channel was opened on.
    pub chain_hash: [u8; CHAIN_HASH_SIZE],
    /// Real `short_channel_id` of the funding output, or `None` if unconfirmed.
    pub funding_scid: Option<ShortChannelId>,
    /// Confirmations of the funding transaction, or `0` if unconfirmed.
    pub funding_confirmations: u32,
}

/// Checks whether a received `announcement_signatures` satisfies the BOLT 7
/// requirements on its sender.
pub struct AnnouncementSignaturesOracle;

impl Oracle<AnnouncementSignaturesContext<'_>> for AnnouncementSignaturesOracle {
    fn evaluate(&self, context: &AnnouncementSignaturesContext<'_>) -> Result<(), Violation> {
        let sigs = context.announcement_signatures;
        let fail = |reason: String| {
            Err(Violation::InvalidAnnouncementSignatures(
                sigs.channel_id,
                reason,
            ))
        };

        let Some(channel) = context.channel else {
            return fail("unknown channel_id: no channel is tracked for it".to_string());
        };

        if !channel.config.announce_channel {
            return fail("announce_channel was not set in open_channel".to_string());
        }

        if !channel.is_channel_ready_exchanged() {
            return fail("channel_ready was not sent and received yet".to_string());
        }

        if context.funding_confirmations < ANNOUNCEMENT_DEPTH {
            return fail(format!(
                "received with {} funding confirmation(s), below {ANNOUNCEMENT_DEPTH}",
                context.funding_confirmations,
            ));
        }

        if context.funding_scid != Some(sigs.short_channel_id) {
            return fail(format!(
                "short_channel_id {} is not that of the funding output",
                sigs.short_channel_id,
            ));
        }

        let side = channel.holder.side;
        let local_funding_pubkey = channel.config.party(side).funding_pubkey;
        let target_funding_pubkey = channel.config.party(side.other()).funding_pubkey;
        let mut nodes = [
            (context.local_pubkey, local_funding_pubkey),
            (context.target_pubkey, target_funding_pubkey),
        ];
        nodes.sort_by_key(|(node_id, _)| node_id.serialize());
        let [(node_id_1, bitcoin_key_1), (node_id_2, bitcoin_key_2)] = nodes;
        let digest = ChannelAnnouncement {
            // Not part of the digest.
            node_signature_1: sigs.node_signature,
            node_signature_2: sigs.node_signature,
            bitcoin_signature_1: sigs.bitcoin_signature,
            bitcoin_signature_2: sigs.bitcoin_signature,
            // BOLT 9 defines no channel features.
            features: Vec::new(),
            chain_hash: context.chain_hash,
            short_channel_id: sigs.short_channel_id,
            node_id_1,
            node_id_2,
            bitcoin_key_1,
            bitcoin_key_2,
            extra: Vec::new(),
        }
        .signing_digest();

        let secp = Secp256k1::verification_only();
        if secp
            .verify_ecdsa(&digest, &sigs.node_signature, &context.target_pubkey)
            .is_err()
        {
            return fail("node_signature is not valid for the target's node_id".to_string());
        }
        if secp
            .verify_ecdsa(&digest, &sigs.bitcoin_signature, &target_funding_pubkey)
            .is_err()
        {
            return fail(
                "bitcoin_signature is not valid for the target's funding_pubkey".to_string(),
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bolt::{ChannelId, REGTEST_CHAIN_HASH};
    use crate::test_harness::{funded_channel_state, pubkey, secret_key};
    use bitcoin::secp256k1::ecdsa::Signature;

    const SCID: ShortChannelId = ShortChannelId::new(800_000, 2, 0);

    // node keys are 3 for the target and 4 for us, funding keys 2 and 1
    fn sigs() -> AnnouncementSignatures {
        let zero = Signature::from_compact(&[0; 64]).expect("zero signature parses");
        let mut ca = ChannelAnnouncement {
            node_signature_1: zero,
            node_signature_2: zero,
            bitcoin_signature_1: zero,
            bitcoin_signature_2: zero,
            features: Vec::new(),
            chain_hash: REGTEST_CHAIN_HASH,
            short_channel_id: SCID,
            node_id_1: pubkey(3),
            node_id_2: pubkey(4),
            bitcoin_key_1: pubkey(2),
            bitcoin_key_2: pubkey(1),
            extra: Vec::new(),
        };
        ca.sign(
            &secret_key(3),
            &secret_key(4),
            &secret_key(2),
            &secret_key(1),
        );
        AnnouncementSignatures {
            channel_id: ChannelId::new([1; 32]),
            short_channel_id: SCID,
            node_signature: ca.node_signature_1,
            bitcoin_signature: ca.bitcoin_signature_1,
        }
    }

    fn channel() -> ChannelState {
        let mut channel = funded_channel_state();
        channel.config.announce_channel = true;
        channel.holder_next_per_commitment_point = Some(pubkey(5));
        channel.record_counterparty_channel_ready(pubkey(6));
        channel
    }

    fn evaluate(
        sigs: &AnnouncementSignatures,
        channel: Option<&ChannelState>,
        funding_confirmations: u32,
    ) -> Result<(), String> {
        AnnouncementSignaturesOracle
            .evaluate(&AnnouncementSignaturesContext {
                announcement_signatures: sigs,
                channel,
                target_pubkey: pubkey(3),
                local_pubkey: pubkey(4),
                chain_hash: REGTEST_CHAIN_HASH,
                funding_scid: Some(SCID),
                funding_confirmations,
            })
            .map_err(|v| v.to_string())
    }

    #[track_caller]
    fn assert_fails(result: Result<(), String>, expected: &str) {
        let err = result.expect_err("should be rejected");
        assert!(err.contains(expected), "unexpected reason: {err}");
    }

    #[test]
    fn conforming_passes() {
        assert_eq!(evaluate(&sigs(), Some(&channel()), 6), Ok(()));
    }

    #[test]
    fn unknown_channel_fails() {
        assert_fails(evaluate(&sigs(), None, 6), "unknown channel_id");
    }

    #[test]
    fn private_channel_fails() {
        let mut channel = channel();
        channel.config.announce_channel = false;
        assert_fails(evaluate(&sigs(), Some(&channel), 6), "announce_channel");
    }

    #[test]
    fn before_channel_ready_fails() {
        let mut channel = channel();
        channel.holder_next_per_commitment_point = None;
        assert_fails(evaluate(&sigs(), Some(&channel), 6), "channel_ready");
    }

    #[test]
    fn too_few_confirmations_fails() {
        assert_fails(evaluate(&sigs(), Some(&channel()), 5), "below 6");
    }

    #[test]
    fn wrong_scid_fails() {
        let mut sigs = sigs();
        sigs.short_channel_id = ShortChannelId::new(16_000_000, 0, 0);
        assert_fails(evaluate(&sigs, Some(&channel()), 6), "funding output");
    }

    #[test]
    fn invalid_signatures_fail() {
        let mut bad = sigs();
        bad.node_signature = bad.bitcoin_signature;
        assert_fails(evaluate(&bad, Some(&channel()), 6), "node_signature");

        let mut bad = sigs();
        bad.bitcoin_signature = bad.node_signature;
        assert_fails(evaluate(&bad, Some(&channel()), 6), "bitcoin_signature");
    }
}
