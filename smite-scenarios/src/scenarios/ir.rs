//! IR program scenario: deserialize a postcard `Program` from the fuzz input
//! and execute it against the target over an established encrypted connection.

use std::marker::PhantomData;

use smite::bitcoin::BitcoinCli;
use smite::noise::NoiseConnection;
use smite::scenarios::{Scenario, ScenarioError, ScenarioResult};
use smite::violation::Violation;
use smite_ir::Program;

use super::{SnapshotSetup, is_known_parked_error};
use crate::executor::{ExecuteError, Executor};
use crate::targets::Target;

/// Scenario that executes IR programs against a target over an encrypted
/// connection established by `S`.
///
/// The program is expected to be well-formed and produced by `smite-ir`'s
/// mutators or generators; the executor panics on invariant violations
/// (out-of-bounds variable refs, type mismatches, `MineBlocks(0)`, etc.).
pub struct IrScenario<T: Target, S: SnapshotSetup<T>> {
    /// Executes IR programs and owns the connection, bitcoin-cli handle,
    /// program context, and the target's RPC handle. Created once before the
    /// snapshot and reused across fuzzing runs.
    ///
    /// Declared before `target` so the peer connection closes first and doesn't
    /// stall the target's shutdown.
    executor: Executor<NoiseConnection, BitcoinCli, T::Rpc>,
    target: T,
    // S is only used for static dispatch on S::setup(), not stored.
    _phantom: PhantomData<S>,
}

impl<T: Target, S: SnapshotSetup<T>> Scenario for IrScenario<T, S> {
    fn new(_args: &[String]) -> Result<Self, ScenarioError> {
        let target = T::start(T::Config::default())?;
        let (conn, context) = S::setup(&target)?;
        let bitcoin_cli = target.bitcoin_cli().clone();
        let executor = Executor::new(conn, bitcoin_cli, target.rpc(), context);
        Ok(Self {
            executor,
            target,
            _phantom: PhantomData,
        })
    }

    fn run(&mut self, input: &[u8]) -> ScenarioResult {
        let start = std::time::Instant::now();

        let program = match postcard::from_bytes::<Program>(input) {
            Ok(p) => p,
            Err(e) => return ScenarioResult::Fail(format!("postcard decode: {e}")),
        };

        log::debug!(
            "[{:?}] Executing IR program ({} instructions, {} input bytes)",
            start.elapsed(),
            program.instructions.len(),
            input.len(),
        );

        // Set when the target has sent an error after which it is known to not
        // service this connection any further. See `is_known_parked_error`.
        let mut parked = false;

        // Set when a target RPC call failed.
        let mut rpc_error = None;

        match self.executor.execute(&program, start) {
            Ok(()) => {
                log::debug!("[{:?}] Program executed successfully", start.elapsed());
            }
            Err(ExecuteError::Connection(e)) => {
                // Target may have closed the connection in response to bad
                // input. check_alive below is the authority on whether that's a
                // crash.
                log::debug!("[{:?}] execute connection error: {e}", start.elapsed());
            }
            Err(ExecuteError::Rpc(e)) => {
                // The target's RPC side failed. Whether that's a bug of its
                // own or a symptom of a crash/hang is decided below.
                log::debug!("[{:?}] execute rpc error: {e}", start.elapsed());
                rpc_error = Some(e);
            }
            Err(e @ ExecuteError::UnexpectedMessage { .. }) => {
                // Target replied with an unexpected message type (often
                // Error/Warning when rejecting our input). Usually normal
                // protocol behavior.
                log::debug!("[{:?}] {e}", start.elapsed());
            }
            Err(ExecuteError::PeerError(e)) => {
                // Normal protocol behavior: the target rejected our input.
                parked = is_known_parked_error(&e);
                log::debug!("[{:?}] peer error (parked: {parked})", start.elapsed());
            }
            Err(ExecuteError::Decode(e)) => {
                // Either our decoder is incomplete or the target sent something
                // the spec doesn't allow.
                return ScenarioResult::Fail(format!("decode error: {e}"));
            }
            Err(ExecuteError::InsufficientFunds(e)) => {
                // The mutator generated a funding amount/feerate combination
                // the available UTXOs can't cover. Not a bug in the target.
                log::debug!("[{:?}] insufficient funds: {e}", start.elapsed());
            }
            Err(ExecuteError::Commitment(e)) => {
                // The program sent updates or commitments our channel state
                // can't build a valid commitment from. Not a bug in the target.
                log::debug!("[{:?}] invalid commitment: {e}", start.elapsed());
            }
            Err(ExecuteError::Violation(v)) => {
                let violation = v.to_string();
                if T::is_violation_known(&violation) {
                    log::debug!(
                        "[{:?}] suppressed known violation: {violation}",
                        start.elapsed(),
                    );
                } else {
                    // The target broke a protocol invariant.
                    return ScenarioResult::Fail(violation);
                }
            }
        }

        // Ping-pong sync to ensure the target has at least done the initial
        // processing of all previous messages. Timeouts here signal a hang,
        // unless we know the connection has been parked by the target, in which
        // case we continue without requiring a pong.
        if parked {
            log::info!(
                "[{:?}] connection parked by target, skipping ping-pong",
                start.elapsed()
            );
        } else {
            loop {
                match self.executor.ping_pong(start) {
                    Ok(()) => {
                        log::debug!("[{:?}] Target responded with pong", start.elapsed());
                        break;
                    }
                    Err(ExecuteError::PeerError(_)) => {
                        log::info!("[{:?}] connection parked by target", start.elapsed());
                        break;
                    }
                    Err(ExecuteError::Decode(e)) => {
                        return ScenarioResult::Fail(format!("decode error: {e}"));
                    }
                    Err(ExecuteError::Violation(v)) => {
                        let violation = v.to_string();
                        if !T::is_violation_known(&violation) {
                            return ScenarioResult::Fail(violation);
                        }
                        // Ping again, as the pong is still outstanding.
                        log::debug!(
                            "[{:?}] suppressed known violation: {violation}",
                            start.elapsed(),
                        );
                    }
                    Err(e) => {
                        log::debug!("[{:?}] ping_pong: {e}", start.elapsed());
                        if e.is_timeout() {
                            return ScenarioResult::Fail(Violation::Hung.to_string());
                        }
                        break;
                    }
                }
            }
        }

        if let Err(e) = self.target.check_alive() {
            log::debug!("[{:?}] check_alive: {e}", start.elapsed());
            return ScenarioResult::Fail(Violation::Crashed.to_string());
        }

        // The target neither crashed nor hanged, yet its RPC call failed, so
        // the failure is an issue on the target side.
        if let Some(e) = rpc_error {
            return ScenarioResult::Fail(format!("rpc error: {e}"));
        }

        ScenarioResult::Ok
    }
}
