//! Smoke tests that run one funding flow against a real target and check that
//! it sends `channel_ready`, so a workload bump that breaks the flow fails CI
//! instead of silently cutting fuzzing coverage.
//!
//! They need the target and `bitcoind` on `PATH`, so each test re-runs itself
//! inside the target's workload image. Build the image from the current
//! workload first, since a stale image tests the old target:
//!
//! ```sh
//! smitebot build --target lnd --scenario ir
//! cargo test -p smite-scenarios --lib -- --ignored smoke::lnd
//! ```

use super::harness::{SampleOpenChannel, funded_open_channel, opener_funding_sk};
use super::programs::negotiate_channel;
use crate::executor::*;
use crate::scenarios::{PostInitSetup, SnapshotSetup};
use crate::targets::{ClnTarget, EclairTarget, LdkTarget, LndTarget, Target};
use smite::bolt::ChannelTypeVariant;
use smite_ir::builder::ProgramBuilder;
use std::process::Command;
use std::time::Instant;

/// Set inside the container, where the test runs against the target.
const IN_IMAGE_ENV: &str = "SMITE_SMOKE_IN_IMAGE";

#[test]
#[ignore = "needs docker and the smite-lnd-ir image"]
fn lnd() {
    smoke_test::<LndTarget>("lnd");
}

#[test]
#[ignore = "needs docker and the smite-ldk-ir image"]
fn ldk() {
    smoke_test::<LdkTarget>("ldk");
}

#[test]
#[ignore = "needs docker and the smite-cln-ir image"]
fn cln() {
    smoke_test::<ClnTarget>("cln");
}

#[test]
#[ignore = "needs docker and the smite-eclair-ir image"]
fn eclair() {
    smoke_test::<EclairTarget>("eclair");
}

/// Runs [`assert_reaches_channel_ready`] for `T` inside `smite-<name>-ir`,
/// by re-running this test there.
fn smoke_test<T: Target>(name: &str) {
    if std::env::var_os(IN_IMAGE_ENV).is_some() {
        assert_reaches_channel_ready::<T>();
        return;
    }

    let exe = std::env::current_exe().expect("test binary path");
    // libtest names tests by their path without the crate.
    let (_, module) = module_path!().split_once("::").expect("module in a crate");
    // Inherited stdio streams the run live, past libtest's output capture.
    let status = Command::new("docker")
        .args(["run", "--rm", "--pull=never"])
        .args(["--tmpfs", "/tmp:rw,exec,size=1g"])
        .args(["-e", "RUST_LOG", "-e"])
        .arg(format!("{IN_IMAGE_ENV}=1"))
        .arg("-v")
        .arg(format!("{}:/test:ro", exe.display()))
        .arg(format!("smite-{name}-ir"))
        .args(["/test", "--ignored", "--nocapture", "--exact"])
        .arg(format!("{module}::{name}"))
        .status()
        .expect("docker runs");
    assert!(status.success(), "smite-{name}-ir: {status}");
}

/// Starts `T` the way `IrScenario` does, runs [`funding_flow_program`], and
/// asserts that the target's `channel_ready` arrived.
fn assert_reaches_channel_ready<T: Target>() {
    let _ = simple_logger::init_with_level(log::Level::Debug);

    let target = T::start(T::Config::default()).expect("target starts");
    let (conn, context) = PostInitSetup::setup(&target).expect("setup succeeds");
    let mut executor = Executor::new(conn, target.bitcoin_cli().clone(), target.rpc(), context);

    executor
        .execute(&funding_flow_program(), Instant::now())
        .expect("funding flow runs");
    assert!(
        executor
            .channel_states
            .values()
            .any(|state| state.received_channel_ready_point.is_some()),
        "target never sent channel_ready",
    );
}

/// [`funded_open_channel`] at a feerate under CLN's regtest cap and with
/// anchors, which Eclair requires.
fn smoke_open_channel() -> SampleOpenChannel {
    let mut oc = funded_open_channel();
    oc.message.feerate_per_kw = 2_500;
    oc.message.tlvs.channel_type = Some(ChannelTypeVariant::Anchors.encode());

    oc
}

/// Opens [`smoke_open_channel`], funds it, mines Eclair's 8-block depth, and
/// waits for the target's `channel_ready`.
fn funding_flow_program() -> Program {
    let mut b = ProgramBuilder::new();

    let negotiated = negotiate_channel(&mut b, &smoke_open_channel());
    let open_channel = negotiated.open_channel.vars;
    let acceptor_funding_pubkey = b.append(
        Operation::ExtractAcceptChannel(AcceptChannelField::FundingPubkey),
        &[negotiated.accept_channel],
    );
    let funding_tx = b.append(
        Operation::CreateFundingTransaction,
        &[
            open_channel.funding_pubkey,
            acceptor_funding_pubkey,
            open_channel.funding_satoshis,
            open_channel.feerate_per_kw,
        ],
    );
    let privkey = b.append(
        Operation::LoadPrivateKey(opener_funding_sk().secret_bytes()),
        &[],
    );
    let funding_created = b.append(
        Operation::SendFundingCreated,
        &[
            funding_tx,
            privkey,
            privkey,
            open_channel.temporary_channel_id,
        ],
    );
    b.append(Operation::RecvFundingSigned, &[funding_created]);
    b.append(Operation::BroadcastTransaction, &[funding_tx]);
    b.append(Operation::MineBlocks(8), &[]);
    b.append(Operation::RecvChannelReady, &[]);

    b.build()
}
