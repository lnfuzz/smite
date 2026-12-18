//! Core library for the smite coverage-guided fuzzing framework.
//!
//! Smite finds bugs in Lightning Network implementations by sending
//! fuzz-derived protocol messages to target nodes (LND, LDK, CLN, Eclair)
//! and checking whether they crash or violate invariants. This crate
//! provides the building blocks that scenarios and targets are built on.
//!
//! # Modules
//! - [`bitcoin`] - Utilities for interacting with `bitcoind` instances via `bitcoin-cli`.
//! - [`bolt`] - BOLT message encoding and decoding.
//! - [`channel_state`] - BOLT 2 state of a channel past negotiation.
//! - [`channel_tx`] - BOLT 3 channel transaction construction (funding and commitment).
//! - [`invoice`] - BOLT 11 invoice decoding.
//! - [`noise`] - BOLT 8 `Noise_XK` encrypted transport.
//! - [`onion`] - BOLT 4 onion routing (Sphinx) packets.
//! - [`oracles`] - Protocol invariant checks.
//! - [`pending_channel`] - BOLT 2 channel negotiation state.
//! - [`process`] - Managed subprocess utilities.
//! - [`rpc`] - Clients for target node RPC (JSON-RPC over Unix socket, JSON over HTTP).
//! - [`runners`] - Fuzz input delivery (Nyx and local modes).
//! - [`scenarios`] - Scenario trait and the [`scenarios::smite_run`] entry point.
//! - [`violation`] - Target-misbehavior findings that make a test case fail.

pub mod bitcoin;
pub mod bolt;
pub mod channel_state;
pub mod channel_tx;
pub mod invoice;
pub mod noise;
#[cfg(feature = "nyx")]
pub mod nyx_log;
pub mod onion;
pub mod oracles;
pub mod pending_channel;
pub mod process;
pub mod rpc;
pub mod runners;
pub mod scenarios;
#[cfg(test)]
mod test_harness;
pub mod violation;
