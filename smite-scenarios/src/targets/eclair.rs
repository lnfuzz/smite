//! Eclair target implementation.
//!
//! Eclair is written in Scala (JVM), so instrumentation is provided by a custom
//! Java bytecode agent that writes coverage directly to AFL shared memory via
//! JNI.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use bitcoin::secp256k1;
use serde::Deserialize;
use smite::bitcoin::BitcoinCli;
use smite::process::ManagedProcess;
use smite::rpc::{FUZZ_RPC_TIMEOUT, RpcError, SETUP_RPC_TIMEOUT, http_request};

use super::bitcoind;
use super::{Target, TargetError, TargetRpc, check_crash_log};
use crate::profile::Profile;

/// API password for Eclair's REST API.
const API_PASSWORD: &str = "fuzzpass";

/// Basic auth header for Eclair's REST API, encoding an empty user and
/// [`API_PASSWORD`].
const API_AUTHORIZATION: &str = "Basic OmZ1enpwYXNz";

/// bitcoind wallet Eclair spends from, kept apart from the fuzzer's wallet.
const ECLAIR_WALLET: &str = "eclair";

/// Configuration for the Eclair target.
pub struct EclairConfig {
    /// Bitcoin RPC port (default: 18443 for regtest).
    pub bitcoind_rpc_port: u16,
    /// Bitcoin P2P port (default: 18444 for regtest).
    pub bitcoind_p2p_port: u16,
    /// Eclair P2P listen port (default: 9735).
    pub eclair_p2p_port: u16,
    /// Eclair REST API port (default: 8080).
    pub eclair_api_port: u16,
    /// ZMQ block notification port (default: 29000).
    pub zmq_block_port: u16,
    /// ZMQ transaction notification port (default: 29001).
    pub zmq_tx_port: u16,
}

impl Default for EclairConfig {
    fn default() -> Self {
        Self {
            bitcoind_rpc_port: 18443,
            bitcoind_p2p_port: 18444,
            eclair_p2p_port: 9735,
            eclair_api_port: 8080,
            zmq_block_port: 29000,
            zmq_tx_port: 29001,
        }
    }
}

impl EclairConfig {
    fn bitcoind_config(&self) -> bitcoind::BitcoindConfig {
        bitcoind::BitcoindConfig {
            rpc_port: self.bitcoind_rpc_port,
            p2p_port: self.bitcoind_p2p_port,
            zmq_hashblock_port: Some(self.zmq_block_port),
            zmq_tx_port: Some(self.zmq_tx_port),
            // Eclair requires bech32 address/change types for proper segwit wallet behavior
            extra_args: vec!["-addresstype=bech32".into(), "-changetype=bech32".into()],
            ..bitcoind::BitcoindConfig::default()
        }
    }
}

/// RPC handle for interacting with eclair node target.
#[derive(Debug, Clone)]
pub struct EclairRpc {
    /// Eclair REST API port.
    api_port: u16,
    /// Read/write timeout for each call.
    timeout: Duration,
}

impl EclairRpc {
    /// Creates an RPC handle for the Eclair REST API on `api_port`, with
    /// `timeout` bounding the connect and each read and write of every call.
    fn new(api_port: u16, timeout: Duration) -> Self {
        Self { api_port, timeout }
    }

    /// Calls the Eclair REST `endpoint` as a POST with a form-encoded body.
    fn run(&self, endpoint: &str, form: &str) -> Result<serde_json::Value, RpcError> {
        let headers = [
            ("Authorization", API_AUTHORIZATION),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ];
        http_request(
            "POST",
            self.api_port,
            &format!("/{endpoint}"),
            &headers,
            form,
            self.timeout,
        )
    }
}

impl TargetRpc for EclairRpc {
    /// Eclair receives new blocks directly from bitcoind over ZMQ, so no manual
    /// chain synchronization is required.
    fn chain_sync(&mut self) {}

    /// RPC to register an any-amount invoice on Eclair.
    ///
    /// # Panics
    ///
    /// - If Eclair answers with an error, which means the call itself is at
    ///   fault rather than the target having crashed/hanged.
    fn create_invoice(&mut self) -> Result<String, RpcError> {
        // Eclair requires a description, and omitting amountMsat makes the
        // invoice any-amount.
        let result = self.run("createinvoice", "description=smite")?;
        Ok(result["serialized"]
            .as_str()
            .expect("valid bolt11 invoice")
            .to_owned())
    }
}

/// Eclair Lightning node target.
///
/// Field order matters: `eclair` is declared before `bitcoind` so it drops first,
/// which allows Eclair to exit cleanly.
pub struct EclairTarget {
    eclair: ManagedProcess,
    #[allow(dead_code)] // bitcoind shuts down on drop
    bitcoind: ManagedProcess,
    pubkey: secp256k1::PublicKey,
    addr: SocketAddr,
    bitcoin_cli: BitcoinCli,
    api_port: u16,
    #[allow(dead_code)] // TempDir auto-cleans on drop
    temp_dir: Option<tempfile::TempDir>,
}

impl EclairTarget {
    /// Writes eclair.conf to the eclair data directory.
    fn write_config(config: &EclairConfig, eclair_dir: &Path) -> Result<(), TargetError> {
        let conf = format!(
            "eclair.chain=regtest\n\
             eclair.server.port={eclair_p2p_port}\n\
             eclair.api.enabled=true\n\
             eclair.api.port={eclair_api_port}\n\
             eclair.api.password={api_password}\n\
             eclair.bitcoind.rpcuser=rpcuser\n\
             eclair.bitcoind.rpcpassword=rpcpass\n\
             eclair.bitcoind.rpcport={bitcoind_rpc_port}\n\
             eclair.bitcoind.wallet={ECLAIR_WALLET}\n\
             eclair.bitcoind.zmqblock=\"tcp://127.0.0.1:{zmq_block_port}\"\n\
             eclair.bitcoind.zmqtx=\"tcp://127.0.0.1:{zmq_tx_port}\"\n\
             {target_config}\n",
            eclair_p2p_port = config.eclair_p2p_port,
            eclair_api_port = config.eclair_api_port,
            api_password = API_PASSWORD,
            bitcoind_rpc_port = config.bitcoind_rpc_port,
            zmq_block_port = config.zmq_block_port,
            zmq_tx_port = config.zmq_tx_port,
            target_config = Profile::load()?.target_config.join("\n"),
        );
        fs::write(eclair_dir.join("eclair.conf"), conf)?;
        Ok(())
    }

    /// Creates and funds Eclair's bitcoind wallet. Eclair keeps its keys in
    /// bitcoind, so this can run before Eclair starts.
    fn fund_wallet(bitcoin_cli: &BitcoinCli) -> Result<(), TargetError> {
        let wallet = BitcoinCli {
            wallet: ECLAIR_WALLET.into(),
            ..bitcoin_cli.clone()
        };
        wallet.call(&["createwallet", ECLAIR_WALLET])?;
        let address = wallet.call(&["getnewaddress"])?;
        bitcoind::fund_wallet(bitcoin_cli, &address)
    }

    /// Starts Eclair and waits for it to be ready and synced.
    /// Returns the process and Eclair's identity pubkey.
    fn start_eclair(
        config: &EclairConfig,
        data_dir: &Path,
    ) -> Result<(ManagedProcess, secp256k1::PublicKey), TargetError> {
        log::info!("Starting eclair...");

        let eclair_dir = data_dir.join("eclair");
        fs::create_dir_all(&eclair_dir)?;

        Self::write_config(config, &eclair_dir)?;

        let mut cmd = Command::new("eclair-node.sh");

        // LD_PRELOAD the crash handler to report crashes immediately (before
        // process teardown closes TCP sockets).
        if let Ok(handler) = std::env::var("SMITE_CRASH_HANDLER") {
            cmd.env("LD_PRELOAD", handler);
        }

        cmd.arg(format!("-Declair.datadir={}", eclair_dir.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let eclair = ManagedProcess::spawn(&mut cmd, "eclair")?;

        // Wait for Eclair to be ready and fully synced. We poll the REST API
        // until blockHeight matches the block that confirmed its funding.
        log::info!("Waiting for eclair to be ready and synced...");
        for _ in 0..120 {
            if let Ok((pubkey, blockheight)) = Self::query_info(config) {
                if blockheight >= bitcoind::FUNDED_HEIGHT {
                    log::info!("eclair synced (blockheight={blockheight})");
                    return Ok((eclair, pubkey));
                }
                log::debug!("eclair not yet synced (blockheight={blockheight})");
            }
            std::thread::sleep(Duration::from_secs(1));
        }

        Err(TargetError::StartFailed(
            "eclair failed to sync chain".into(),
        ))
    }

    /// Queries Eclair's identity public key and block height via getinfo.
    fn query_info(config: &EclairConfig) -> Result<(secp256k1::PublicKey, u64), TargetError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct GetInfoResponse {
            node_id: String,
            block_height: u64,
        }

        let result = EclairRpc::new(config.eclair_api_port, SETUP_RPC_TIMEOUT)
            .run("getinfo", "")
            .map_err(|e| TargetError::StartFailed(format!("eclair getinfo failed: {e}")))?;
        let info: GetInfoResponse = serde_json::from_value(result).map_err(|e| {
            TargetError::StartFailed(format!("failed to parse eclair getinfo result: {e}"))
        })?;

        log::info!(
            "Eclair nodeId: {}, blockHeight: {}",
            info.node_id,
            info.block_height
        );

        let pubkey_bytes = hex::decode(&info.node_id)
            .map_err(|e| TargetError::StartFailed(format!("failed to decode pubkey hex: {e}")))?;

        let pubkey = secp256k1::PublicKey::from_slice(&pubkey_bytes)
            .map_err(|e| TargetError::StartFailed(format!("failed to parse pubkey: {e}")))?;

        Ok((pubkey, info.block_height))
    }
}

impl Target for EclairTarget {
    type Config = EclairConfig;
    type Rpc = EclairRpc;

    fn start(config: Self::Config) -> Result<Self, TargetError> {
        let (data_path, temp_dir) = bitcoind::resolve_data_dir()?;

        let (bitcoind, bitcoin_cli) = bitcoind::start(&config.bitcoind_config(), &data_path)?;
        Self::fund_wallet(&bitcoin_cli)?;
        let (eclair, pubkey) = Self::start_eclair(&config, &data_path)?;
        let addr = SocketAddr::from(([127, 0, 0, 1], config.eclair_p2p_port));

        log::info!("Both daemons are running, ready to fuzz");

        Ok(Self {
            eclair,
            bitcoind,
            pubkey,
            addr,
            bitcoin_cli,
            api_port: config.eclair_api_port,
            temp_dir,
        })
    }

    fn pubkey(&self) -> &secp256k1::PublicKey {
        &self.pubkey
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn rpc(&self) -> Self::Rpc {
        EclairRpc::new(self.api_port, FUZZ_RPC_TIMEOUT)
    }

    fn bitcoin_cli(&self) -> &BitcoinCli {
        &self.bitcoin_cli
    }

    fn check_alive(&mut self) -> Result<(), TargetError> {
        check_crash_log()?;
        if !self.eclair.is_running() {
            return Err(TargetError::Crashed);
        }
        Ok(())
    }

    /// Known violations suppressed until fixed upstream:
    ///
    /// - Eclair currently allows the funder to push out too much funds during
    ///   `open_channel` negotiation, not leaving enough to pay the commitment
    ///   fee or fund the anchor outputs. This situation should be rejected
    ///   early, as required by BOLT 2.
    ///   See: <https://github.com/ACINQ/eclair/issues/3383>
    ///
    /// - Eclair accepts `open_channel` with `option_scid_alias` in
    ///   `channel_type` on a channel that is to be announced, which BOLT 2
    ///   forbids the opener from sending.
    ///   See: <https://github.com/ACINQ/eclair/issues/3374>
    fn known_violations() -> &'static [&'static [&'static str]] {
        &[
            &[
                "accepted invalid open_channel: opener balance",
                "sat cannot cover the commitment fee of",
            ],
            &[
                "accepted invalid open_channel: opener balance",
                "sat cannot cover anchor cost of",
            ],
            &[
                "accepted invalid open_channel: option_scid_alias requires the channel to be private",
            ],
        ]
    }
}
