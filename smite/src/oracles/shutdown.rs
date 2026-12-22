//! BOLT 2 `shutdown` oracle, for the cooperative close flow.

use super::Oracle;
use crate::bolt::Shutdown;
use crate::channel_state::ChannelState;
use crate::violation::Violation;

/// Context for `ShutdownOracle`
pub struct ShutdownContext<'a> {
    /// The `shutdown` received from the peer.
    pub shutdown: &'a Shutdown,
    /// The channel the `shutdown` belongs to, identified by its `channel_id`,
    /// or `None` if no channel is tracked for it.
    pub channel: Option<&'a ChannelState>,
}

/// Checks that a received `shutdown` names a channel we track, that the target
/// funded it, and that it is the only one for that channel.
pub struct ShutdownOracle;

impl Oracle<ShutdownContext<'_>> for ShutdownOracle {
    fn evaluate(&self, context: &ShutdownContext<'_>) -> Result<(), Violation> {
        let Shutdown { channel_id, .. } = context.shutdown;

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

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bolt::ChannelId;
    use crate::test_harness::{funded_channel_state, p2wpkh};

    /// Valid `shutdown` message for testing.
    fn shutdown() -> Shutdown {
        Shutdown::for_channel(ChannelId::new([1u8; 32]), p2wpkh())
    }

    /// Oracle inputs for testing. Defaults to a conforming `shutdown` for a
    /// funded channel.
    struct OracleInputs {
        shutdown: Shutdown,
        channel: Option<ChannelState>,
    }

    impl Default for OracleInputs {
        fn default() -> Self {
            Self {
                shutdown: shutdown(),
                channel: Some(funded_channel_state()),
            }
        }
    }

    impl OracleInputs {
        fn evaluate(&self) -> Result<(), Violation> {
            ShutdownOracle.evaluate(&ShutdownContext {
                shutdown: &self.shutdown,
                channel: self.channel.as_ref(),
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
    fn rejects_second_shutdown() {
        let mut inputs = OracleInputs::default();
        inputs.channel_mut().received_shutdown_script = Some(p2wpkh());

        assert_fail(
            &inputs,
            "second shutdown: one was already received for this channel",
        );
    }
}
