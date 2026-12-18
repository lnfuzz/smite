//! BOLT 2 `funding_signed` oracle, for the v1 outbound channel funding flow.

use super::Oracle;
use crate::bolt::FundingSigned;
use crate::channel_state::ChannelState;
use crate::violation::Violation;

/// Context for `FundingSignedOracle`
pub struct FundingSignedContext<'a> {
    /// The `funding_signed` received from the peer.
    pub funding_signed: &'a FundingSigned,
    /// The channel the `funding_signed` belongs to, identified by its
    /// `channel_id`, or `None` if no matching `funding_created` was sent.
    pub channel: Option<&'a ChannelState>,
}

/// Checks whether the `funding_created` answered by a `funding_signed` satisfied
/// the BOLT 2 v1 channel establishment requirements for acceptance, and whether
/// the `funding_signed` itself satisfies them.
pub struct FundingSignedOracle;

impl Oracle<FundingSignedContext<'_>> for FundingSignedOracle {
    fn evaluate(&self, context: &FundingSignedContext<'_>) -> Result<(), Violation> {
        // Check that the `funding_signed` answers a known `funding_created`.
        let Some(channel) = context.channel else {
            return Err(Violation::InvalidFundingSigned(
                context.funding_signed.channel_id,
                "unknown channel_id: no funding_created was sent for this channel".to_string(),
            ));
        };

        // Check that this is the first `funding_signed` for this channel.
        //
        // NOTE: Besides a genuine resend, this also catches a valid
        // `funding_signed` for a new channel whose channel_id collides with an
        // existing one due to the XOR relationship between channel_id and the
        // funding outpoint. BOLT 2 does not specify how to handle this, but
        // LND, LDK, and Eclair all reject such channels. Since channel_id is
        // reused across messages, accepting a collision could cause
        // cross-channel state contamination and lead to more serious bugs. Such
        // collisions are also extremely unlikely to occur naturally, so the
        // target should reject them.
        // see: https://github.com/ElementsProject/lightning/issues/9274#issuecomment-5316110622
        if channel.funding_signed_received {
            return Err(Violation::InvalidFundingSigned(
                context.funding_signed.channel_id,
                "duplicate funding_signed: channel already funded".to_string(),
            ));
        }

        // Check whether we sent a valid signature during `funding_created`.
        if channel.sent_invalid_signature {
            return Err(Violation::InvalidFundingSigned(
                context.funding_signed.channel_id,
                "accepted invalid funding_created: signature is not valid".to_string(),
            ));
        }

        // Check that the `funding_signed` itself is valid.
        //
        // NOTE: If the colliding channel never received its own
        // `funding_signed`, a channel_id collision (see above) surfaces here as
        // an invalid signature instead.
        if !channel.config.verify_counterparty_signatures(
            &channel.commitments,
            &channel.holder,
            &context.funding_signed.signature,
            &[],
        ) {
            return Err(Violation::InvalidFundingSigned(
                context.funding_signed.channel_id,
                "invalid funding_signed: signature is not valid".to_string(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bolt::{COMPACT_SIGNATURE_SIZE, ChannelId};
    use crate::channel_tx::{HolderIdentity, Side};
    use crate::test_harness::{channel_state, secret_key};
    use bitcoin::secp256k1::ecdsa::Signature;

    /// Valid `funding_signed` message for testing.
    fn funding_signed(channel: &ChannelState) -> FundingSigned {
        let skey2 = secret_key(2);
        let acceptor = HolderIdentity {
            side: Side::Acceptor,
            funding_privkey: skey2,
            htlc_basepoint_privkey: skey2,
        };
        FundingSigned {
            channel_id: ChannelId::v1_from_funding_outpoint(channel.config.funding_outpoint),
            signature: channel
                .config
                .sign_counterparty_commitment(&channel.commitments, &acceptor)
                .0,
        }
    }

    #[track_caller]
    fn assert_pass(funding_signed: &FundingSigned, channel: Option<&ChannelState>) {
        if let Err(err) = FundingSignedOracle.evaluate(&FundingSignedContext {
            funding_signed,
            channel,
        }) {
            panic!("expected pass, got: {err}");
        }
    }

    #[track_caller]
    fn assert_fail(funding_signed: &FundingSigned, channel: Option<&ChannelState>, expected: &str) {
        match FundingSignedOracle.evaluate(&FundingSignedContext {
            funding_signed,
            channel,
        }) {
            Err(Violation::InvalidFundingSigned(chan_id, reason)) => {
                assert_eq!(funding_signed.channel_id, chan_id);
                assert!(
                    reason.contains(expected),
                    "unexpected failure reason: {reason}"
                );
            }
            _ => panic!("expected failure: {expected}"),
        }
    }

    #[test]
    fn conforming_funding_signed_passes() {
        let channel = channel_state();

        assert_pass(&funding_signed(&channel), Some(&channel));
    }

    #[test]
    fn funding_signed_for_unknown_channel_id() {
        assert_fail(
            &funding_signed(&channel_state()),
            None,
            "unknown channel_id: no funding_created was sent for this channel",
        );
    }

    #[test]
    fn duplicate_funding_signed() {
        let mut channel = channel_state();
        channel.funding_signed_received = true;

        assert_fail(
            &funding_signed(&channel),
            Some(&channel),
            "duplicate funding_signed: channel already funded",
        );
    }

    #[test]
    fn funding_created_with_invalid_signature() {
        let mut channel = channel_state();
        channel.sent_invalid_signature = true;

        assert_fail(
            &funding_signed(&channel),
            Some(&channel),
            "accepted invalid funding_created: signature is not valid",
        );
    }

    #[test]
    fn funding_signed_with_invalid_signature() {
        let channel = channel_state();
        let mut fs = funding_signed(&channel);
        fs.signature = Signature::from_compact(&[0u8; COMPACT_SIGNATURE_SIZE])
            .expect("zero bytes parse as a signature");

        assert_fail(
            &fs,
            Some(&channel),
            "invalid funding_signed: signature is not valid",
        );
    }
}
