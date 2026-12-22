//! BOLT 2 `shutdown` oracle, for the cooperative close flow.

use super::Oracle;
use crate::bolt::{Features, Shutdown, is_standard_shutdown_script};
use crate::channel_state::ChannelState;
use crate::violation::Violation;

/// Context for `ShutdownOracle`
pub struct ShutdownContext<'a> {
    /// The `shutdown` received from the peer.
    pub shutdown: &'a Shutdown,
    /// The channel the `shutdown` belongs to, identified by its `channel_id`,
    /// or `None` if no channel is tracked for it.
    pub channel: Option<&'a ChannelState>,
    /// Features negotiated between the target node and Smite, which decide the
    /// standard `scriptpubkey` forms.
    pub negotiated_features: &'a Features,
}

/// Checks that a received `shutdown` names a channel the target funded, that it
/// is the only one for that channel, that its `scriptpubkey` is a standard form
/// for the negotiated features, and that no updates are pending on our
/// commitment.
pub struct ShutdownOracle;

impl Oracle<ShutdownContext<'_>> for ShutdownOracle {
    fn evaluate(&self, context: &ShutdownContext<'_>) -> Result<(), Violation> {
        let Shutdown {
            channel_id,
            scriptpubkey,
        } = context.shutdown;

        // Check that the `shutdown` names a channel we track.
        let Some(channel) = context.channel else {
            return Err(Violation::InvalidShutdown(
                *channel_id,
                "unknown channel_id: no channel is tracked for it".to_string(),
            ));
        };

        // Check that the target funded the channel by sending its `funding_signed`.
        if !channel.funding_signed_received {
            return Err(Violation::InvalidShutdown(
                *channel_id,
                "unfunded channel: no funding_signed was received for it".to_string(),
            ));
        }

        // Check that this is the first `shutdown` the target sent for the channel.
        if channel.received_shutdown_script.is_some() {
            return Err(Violation::InvalidShutdown(
                *channel_id,
                "second shutdown: one was already received for this channel".to_string(),
            ));
        }

        // Check that the `scriptpubkey` is a form BOLT 2 permits a sender to use.
        if !is_standard_shutdown_script(scriptpubkey, context.negotiated_features) {
            return Err(Violation::InvalidShutdown(
                *channel_id,
                format!(
                    "non-standard scriptpubkey: {} is not permitted for the negotiated features",
                    hex::encode(scriptpubkey),
                ),
            ));
        }

        // Check that the target signed every pending update into our commitment.
        let pending = channel.holder_commitment_updates().pending_commit.len();
        if pending > 0 {
            return Err(Violation::InvalidShutdown(
                *channel_id,
                format!("pending updates: {pending} update(s) are not yet in our commitment"),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bolt::ChannelId;
    use crate::channel_state::CommitmentUpdate;
    use crate::channel_tx::Side;
    use crate::test_harness::{anysegwit, funded_channel_state, p2pkh, p2sh, p2wpkh};

    /// Valid `shutdown` message for testing.
    fn shutdown() -> Shutdown {
        Shutdown::for_channel(ChannelId::new([1u8; 32]), p2wpkh())
    }

    /// Oracle inputs for testing. Defaults to a conforming `shutdown` for a
    /// funded channel.
    struct OracleInputs {
        shutdown: Shutdown,
        channel: Option<ChannelState>,
        negotiated_features: Features,
    }

    impl Default for OracleInputs {
        fn default() -> Self {
            Self {
                shutdown: shutdown(),
                channel: Some(funded_channel_state()),
                negotiated_features: Features::new(),
            }
        }
    }

    impl OracleInputs {
        fn evaluate(&self) -> Result<(), Violation> {
            ShutdownOracle.evaluate(&ShutdownContext {
                shutdown: &self.shutdown,
                channel: self.channel.as_ref(),
                negotiated_features: &self.negotiated_features,
            })
        }

        fn channel_mut(&mut self) -> &mut ChannelState {
            self.channel.as_mut().expect("funded channel")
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
            Err(Violation::InvalidShutdown(chan_id, reason)) => {
                assert_eq!(inputs.shutdown.channel_id, chan_id);
                assert!(
                    reason.contains(expected),
                    "unexpected failure reason: {reason}"
                );
            }
            _ => panic!("expected failure: {expected}"),
        }
    }

    #[test]
    fn accepts_conforming_shutdown() {
        assert_pass(&OracleInputs::default());
    }

    #[test]
    fn rejects_unknown_channel() {
        let inputs = OracleInputs {
            channel: None,
            ..Default::default()
        };

        assert_fail(&inputs, "unknown channel_id: no channel is tracked for it");
    }

    #[test]
    fn rejects_unfunded_channel() {
        let mut inputs = OracleInputs::default();
        inputs.channel_mut().funding_signed_received = false;

        assert_fail(
            &inputs,
            "unfunded channel: no funding_signed was received for it",
        );
    }

    #[test]
    fn rejects_pending_update_on_our_commitment() {
        // The holder is the opener, so an update the acceptor sent is pending
        // on our commitment.
        let mut inputs = OracleInputs::default();
        inputs
            .channel_mut()
            .queue_update(CommitmentUpdate::FailHtlc {
                id: 0,
                offerer: Side::Opener,
            });

        assert_fail(
            &inputs,
            "pending updates: 1 update(s) are not yet in our commitment",
        );
    }

    #[test]
    fn accepts_pending_update_on_target_commitment() {
        // An update we sent is pending on the target's commitment, which does
        // not restrict the target from sending `shutdown`.
        let mut inputs = OracleInputs::default();
        inputs
            .channel_mut()
            .queue_update(CommitmentUpdate::UpdateFee {
                feerate_per_kw: 20_000,
            });

        assert_pass(&inputs);
    }

    #[test]
    fn rejects_second_shutdown() {
        let mut inputs = OracleInputs::default();
        inputs.channel_mut().received_shutdown_script = Some(p2wpkh());

        assert_fail(
            &inputs,
            "second shutdown: one was already received for this channel",
        );
    }

    #[test]
    fn rejects_non_standard_scriptpubkey() {
        // A receiver may accept legacy P2PKH/P2SH, but the target is the sender
        // here, and no feature makes them a standard form for a sender to use.
        for spk in [p2pkh(), p2sh()] {
            let inputs = OracleInputs {
                shutdown: Shutdown::for_channel(shutdown().channel_id, spk),
                negotiated_features: Features::from_bits(&[
                    Features::OPTION_SHUTDOWN_ANYSEGWIT,
                    Features::OPTION_SIMPLE_CLOSE,
                ]),
                ..Default::default()
            };

            assert_fail(&inputs, "non-standard scriptpubkey");
        }
    }

    #[test]
    fn accepts_anysegwit_only_when_negotiated() {
        let inputs = OracleInputs {
            shutdown: Shutdown::for_channel(shutdown().channel_id, anysegwit()),
            ..Default::default()
        };

        assert_fail(&inputs, "non-standard scriptpubkey");

        let inputs = OracleInputs {
            negotiated_features: Features::from_bits(&[Features::OPTION_SHUTDOWN_ANYSEGWIT]),
            ..inputs
        };

        assert_pass(&inputs);
    }
}
