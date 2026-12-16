//! IR program executor.
//!
//! Executes an IR program against a target node over an established connection,
//! producing side effects (sending/receiving messages).

use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{OutPoint, ScriptBuf, Txid};
use smite::bitcoin::{BitcoinCli, TxBlockPosition, Utxo};
use smite::bolt::{
    AcceptChannel, AcceptChannel2, AnnouncementSignatures, ChannelAnnouncement, ChannelId,
    ChannelReady, ChannelReadyTlvs, ChannelUpdate, Features, FromMessage, FundingCreated,
    FundingSigned, Message, MessageType, NodeAnnouncement, OpenChannel, OpenChannel2,
    OpenChannel2Tlvs, OpenChannelTlvs, PAYMENT_ONION_PACKET_SIZE, Pong, ShortChannelId, Shutdown,
    TemporaryChannelId, UpdateAddHtlc, UpdateAddHtlcTlvs,
};
use smite::channel_state::{ChannelState, CommitmentUpdate};
use smite::channel_tx::{
    ChannelConfig, FundingTransaction, HolderIdentity, Htlc, Side, build_funding_transaction,
};
use smite::invoice::Invoice;
use smite::noise::{ConnectionError, NoiseConnection};
use smite::onion::{HopPayload, OnionBuilder};
use smite::oracles::{
    AcceptChannelContext, AcceptChannelOracle, ChannelReadyContext, ChannelReadyOracle,
    FundingSignedContext, FundingSignedOracle, Oracle,
};
use smite::pending_channel::{KeyOrigin, PendingChannel, PendingChannelV2};
use smite::violation::Violation;

use super::message_log::{describe, describe_encoded};
use super::targets::TargetRpc;
use smite_ir::operation::{AcceptChannel2Field, AcceptChannelField, InvoiceField};
use smite_ir::{Operation, Program, Variable, VariableType};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// The timeout used when receiving messages from the target. We will wait this
/// long to receive an expected message before aborting program execution.
///
/// To determine the timeout value, we measured target response times to
/// `open_channel` (`accept_channel` response) and `funding_created`
/// (`funding_signed` response) within the Nyx VM while running a fuzzing
/// campaign that saturated all CPU cores. The *maximum* response times observed
/// were:
/// - LDK: 3ms `accept_channel`; 3ms `funding_signed`
/// - LND: 68ms `accept_channel`; 5ms `funding_signed`
/// - CLN: 142ms `accept_channel`; 179ms `funding_signed`
/// - Eclair: 444ms `accept_channel`; 288ms `funding_signed`
///
/// Thus a timeout of 1s provides more than a 2x buffer over the slowest
/// observed response times.
///
/// TODO: Once HTLC/commitment operations are supported, measure response times
/// for commitment operations and increase timeout if needed.
///
/// TODO: Investigate optimizations to the Eclair workload and remeasure
/// response times to see if timeout can be decreased further.
pub const RECV_IDLE_TIMEOUT: Duration = Duration::from_secs(1);

/// The timeout used when receiving a `channel_ready` message from the target.
///
/// Most targets poll for new blocks every 2s or less, so 5s is enough time to
/// wait for their `channel_ready` after mining the funding transaction.
///
/// FIXME: CLN polls every 30s, so this timeout is not enough for CLN. Look into
/// reconfiguring or patching CLN to poll more frequently.
pub const RECV_CHANNEL_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Abstraction over bitcoin-cli operations, allowing mock implementations in tests.
pub trait BitcoinRpc {
    /// Mines the given number of blocks, including any transactions in the
    /// `private_mempool` in the first block.
    fn mine_blocks(&mut self, num_blocks: u8, private_mempool: &[String]);

    /// Returns the wallet's spendable UTXOs.
    #[must_use]
    fn get_utxos(&mut self) -> Vec<Utxo>;

    /// Returns the scriptPubKey for a newly generated wallet address.
    #[must_use]
    fn get_new_address_script_pubkey(&mut self) -> ScriptBuf;

    /// Signs and broadcasts a transaction. Returns hex-encoded raw transaction
    /// if it is consensus-valid but rejected by mempool policy, so it can be
    /// added to the `private_mempool`; returns `None` if it was broadcast or is
    /// already confirmed.
    #[must_use]
    fn sign_and_broadcast_tx(&mut self, tx: &bitcoin::Transaction) -> Option<String>;

    /// Locks the given outpoints so subsequent [`get_utxos`](Self::get_utxos)
    /// calls exclude them, preventing independently built transactions from
    /// reusing the same coins.
    fn lock_utxos(&mut self, outpoints: &[OutPoint]);

    /// Returns the number of confirmations for the transaction with the given
    /// txid, or `0` if it is unconfirmed or unknown to the node.
    #[must_use]
    fn get_transaction_confirmations(&mut self, txid: Txid) -> u32;

    /// Returns the confirmed block position of the transaction with the given
    /// txid, or `None` if it is unconfirmed or unknown to the node.
    fn get_transaction_block_position(&mut self, txid: Txid) -> Option<TxBlockPosition>;
}

impl BitcoinRpc for BitcoinCli {
    fn mine_blocks(&mut self, num_blocks: u8, private_mempool: &[String]) {
        BitcoinCli::mine_blocks(self, num_blocks, private_mempool);
    }

    fn get_utxos(&mut self) -> Vec<Utxo> {
        BitcoinCli::get_utxos(self)
    }

    fn get_new_address_script_pubkey(&mut self) -> ScriptBuf {
        BitcoinCli::get_new_address_script_pubkey(self)
    }

    fn sign_and_broadcast_tx(&mut self, tx: &bitcoin::Transaction) -> Option<String> {
        BitcoinCli::sign_and_broadcast_tx(self, tx)
    }

    fn lock_utxos(&mut self, outpoints: &[OutPoint]) {
        BitcoinCli::lock_utxos(self, outpoints);
    }

    fn get_transaction_confirmations(&mut self, txid: Txid) -> u32 {
        BitcoinCli::get_transaction_confirmations(self, txid)
    }

    fn get_transaction_block_position(&mut self, txid: Txid) -> Option<TxBlockPosition> {
        BitcoinCli::get_transaction_block_position(self, txid)
    }
}

/// State captured during snapshot setup, available to IR programs at execution
/// time via `LoadContext*` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramContext {
    /// Target node's identity public key.
    pub target_pubkey: PublicKey,
    /// Chain hash (genesis block hash).
    pub chain_hash: [u8; 32],
    /// Current block height at snapshot time.
    pub block_height: u32,
    /// Features negotiated between the target node and Smite. Even and odd
    /// feature bits are treated equivalently, and the distinction carries no
    /// meaning here.
    pub negotiated_features: Features,
    /// Our node's secret key: the Noise static key used for the handshake, and
    /// so the identity the target knows us by.
    pub local_node_secret: SecretKey,
}

/// Abstraction over a Noise-encrypted connection, allowing mock implementations
/// in tests.
pub trait Connection {
    /// Sends an encrypted message.
    ///
    /// # Errors
    ///
    /// Returns an error if the send fails.
    fn send_message(&mut self, msg: &[u8]) -> Result<(), ConnectionError>;

    /// Receives and decrypts the next message.
    ///
    /// # Errors
    ///
    /// Returns an error if the receive fails.
    fn recv_message(&mut self) -> Result<Vec<u8>, ConnectionError>;

    /// Sets the read timeout applied to subsequent `recv_message` calls. `None`
    /// makes reads block indefinitely.
    ///
    /// # Errors
    ///
    /// Returns an error if the timeout cannot be set.
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), ConnectionError>;

    /// Returns the current read timeout or `None` if reads block indefinitely.
    ///
    /// # Errors
    ///
    /// Returns an error if the timeout cannot be read.
    fn read_timeout(&self) -> Result<Option<Duration>, ConnectionError>;
}

impl Connection for NoiseConnection {
    fn send_message(&mut self, msg: &[u8]) -> Result<(), ConnectionError> {
        NoiseConnection::send_message(self, msg)
    }

    fn recv_message(&mut self) -> Result<Vec<u8>, ConnectionError> {
        NoiseConnection::recv_message(self)
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), ConnectionError> {
        NoiseConnection::set_read_timeout(self, timeout)
    }

    fn read_timeout(&self) -> Result<Option<Duration>, ConnectionError> {
        NoiseConnection::read_timeout(self)
    }
}

/// Error from executing an IR program.
///
/// These represent target-side behavior or transport failures. Invariant
/// violations of the program itself cause panics instead.
#[derive(Debug, thiserror::Error)]
pub enum ExecuteError {
    /// Connection or send/receive failure.
    #[error("connection: {0}")]
    Connection(#[from] smite::noise::ConnectionError),

    /// A target RPC call failed.
    #[error("rpc: {0}")]
    Rpc(#[from] smite::rpc::RpcError),

    /// Failed to decode a received message.
    #[error("decode: {0}")]
    Decode(#[from] smite::bolt::BoltError),

    /// Received a different message type than expected.
    #[error("unexpected message: expected {expected}, got {got}")]
    UnexpectedMessage {
        expected: MessageType,
        got: MessageType,
    },

    /// The target sent a BOLT `error`.
    #[error("peer error on {:?}: {}", .0.channel_id, .0.message().unwrap_or("<non-utf8>"))]
    PeerError(smite::bolt::Error),

    /// Wallet UTXOs could not cover the funding amount and fees.
    #[error("funding: {0}")]
    InsufficientFunds(#[from] smite::channel_tx::InsufficientFunds),

    /// The target broke a protocol invariant. Surfaced to the scenario as a
    /// failure; see [`Violation`] for the full catalog of target-bug findings.
    #[error(transparent)]
    Violation(#[from] Violation),
}

/// Executes IR programs against a target over an established connection.
pub struct Executor<C, B, R> {
    /// Connection used to send and receive Lightning messages.
    conn: C,
    /// Interface to bitcoind for wallet and chain operations.
    bitcoin_cli: B,
    /// Interface for interacting with the target node through RPC.
    rpc: R,
    /// Immutable state captured during snapshot setup.
    context: ProgramContext,
    /// Channel states maintained implicitly across program execution, keyed by
    /// `ChannelId`. Created by the funding flow and initialized with the
    /// channel's static configuration and initial commitment state, then
    /// updated as commitments are exchanged and revoked.
    channel_states: HashMap<ChannelId, ChannelState>,
    /// Negotiation state captured during program execution, keyed by
    /// `temporary_channel_id`, so the funding flow can build commitments from
    /// the parameters actually sent on the wire.
    negotiations: HashMap<TemporaryChannelId, PendingChannel>,
    /// Channel establishment v2 negotiation state, keyed by
    /// `temporary_channel_id`.
    negotiations_v2: HashMap<TemporaryChannelId, PendingChannelV2>,
    /// Every pubkey revealed on the wire by either side, mapped to its origin.
    /// We may send the same pubkey more than once, keeping its first origin.
    /// The target must not send a pubkey whose private key is or will be known.
    revealed_pubkeys: HashMap<PublicKey, KeyOrigin>,
    /// Every `short_channel_id` revealed on the wire, both advertised aliases
    /// and derived real ones, mapped to the channel that owns it. The target
    /// must not reuse one across channels.
    revealed_scids: HashMap<ShortChannelId, ChannelId>,
    /// Transactions stored outside Bitcoin Core's mempool, typically because they
    /// were rejected by mempool policy, to be included in the next `MineBlocks`
    /// operation. Each is stored as `(txid, raw_hex)`: re-signing the same
    /// transaction can change its raw hex, but the txid stays the same, so
    /// deduplication keys on the txid while the raw hex is what gets mined.
    private_mempool: Vec<(Txid, String)>,
    /// Transactions broadcast but not yet mined. Unlike `private_mempool`,
    /// which only holds what Bitcoin Core's mempool rejected, this tracks every
    /// broadcast.
    unmined_txids: HashSet<Txid>,
    /// Transactions broadcast and since mined.
    mined_txids: HashSet<Txid>,
}

impl<C: Connection, B: BitcoinRpc, R: TargetRpc> Executor<C, B, R> {
    /// Creates an executor with the given connection, bitcoin-cli handle,
    /// program context, and target RPC handle. Channel state and negotiations
    /// start empty.
    pub fn new(conn: C, bitcoin_cli: B, rpc: R, context: ProgramContext) -> Self {
        let revealed_pubkeys = HashMap::from([(
            context.target_pubkey,
            KeyOrigin::TargetStatic {
                channel: TemporaryChannelId::ALL,
                field: "node_pubkey",
            },
        )]);

        Self {
            conn,
            bitcoin_cli,
            rpc,
            context,
            channel_states: HashMap::new(),
            negotiations: HashMap::new(),
            negotiations_v2: HashMap::new(),
            revealed_pubkeys,
            revealed_scids: HashMap::new(),
            private_mempool: Vec::new(),
            unmined_txids: HashSet::new(),
            mined_txids: HashSet::new(),
        }
    }

    /// Returns a mutable reference to the underlying connection.
    pub fn conn_mut(&mut self) -> &mut C {
        &mut self.conn
    }

    /// Executes an IR program against the target.
    ///
    /// # Errors
    ///
    /// Returns an error when:
    /// - a connection/send/receive operation fails
    /// - a target RPC call fails
    /// - a received message fails to decode
    /// - the target sends an unexpected message type
    /// - wallet funds are insufficient to perform a channel operation
    /// - the initial commitment transaction cannot be constructed
    /// - the target commits a [`Violation`]
    ///
    /// # Panics
    ///
    /// Panics on any invariant violation of the program:
    /// - input count does not match the operation's expected input count
    /// - input variable index out of bounds
    /// - input variable refers to a void instruction
    /// - input variable has the wrong type
    /// - `MineBlocks(0)` (panics inside `BitcoinCli::mine_blocks`)
    /// - `LoadShutdownScript(AnySegwit { .. })` with an out-of-range version or
    ///   program length (panics inside the encoder)
    /// - `LoadBytes` / `LoadFeatures` payload exceeding `MAX_MESSAGE_SIZE` (panics
    ///   inside the encoder)
    /// - `LoadPrivateKey` whose bytes are all-zero or >= the secp256k1 curve
    ///   order. Program producers keep keys in range: the builder draws them
    ///   uniformly (out of range with probability ~2^-128) and the mutator
    ///   repairs any out-of-range result.
    #[allow(clippy::too_many_lines)]
    pub fn execute(
        &mut self,
        program: &Program,
        start: std::time::Instant,
    ) -> Result<(), ExecuteError> {
        let secp = Secp256k1::new();
        let mut variables: Vec<Option<Variable>> = Vec::with_capacity(program.instructions.len());

        for instr in &program.instructions {
            let expected_count = instr.operation.input_types().len();
            assert_eq!(
                instr.inputs.len(),
                expected_count,
                "{:?}: expected {expected_count} inputs, got {}",
                instr.operation,
                instr.inputs.len(),
            );

            let result = match &instr.operation {
                // -- Load operations --
                Operation::LoadAmount(v) => Some(Variable::Amount(*v)),
                Operation::LoadShortChannelId(v) => {
                    Some(Variable::ShortChannelId(ShortChannelId::from_u64(*v)))
                }
                Operation::LoadFeeratePerKw(v) => Some(Variable::FeeratePerKw(*v)),
                Operation::LoadBlockHeight(v) => Some(Variable::BlockHeight(*v)),
                Operation::LoadTimestamp(v) => Some(Variable::Timestamp(*v)),
                Operation::LoadForwardingFee(v) => Some(Variable::ForwardingFee(*v)),
                Operation::LoadU16(v) => Some(Variable::U16(*v)),
                Operation::LoadU8(v) => Some(Variable::U8(*v)),
                Operation::LoadBytes(b) => Some(Variable::Bytes(b.clone())),
                Operation::LoadFeatures(b) => Some(Variable::Features(b.clone())),
                Operation::LoadPrivateKey(k) => Some(Variable::PrivateKey(*k)),
                Operation::LoadChannelId(id) => Some(Variable::ChannelId(ChannelId::new(*id))),
                Operation::LoadHtlcId(v) => Some(Variable::HtlcId(*v)),
                Operation::LoadPaymentField(b) => Some(Variable::PaymentField(*b)),
                Operation::LoadShutdownScript(variant) => Some(Variable::Bytes(variant.encode())),
                Operation::LoadChannelType(variant) => Some(Variable::Features(variant.encode())),
                Operation::LoadTargetPubkeyFromContext => {
                    Some(Variable::Point(self.context.target_pubkey))
                }
                Operation::LoadChainHashFromContext => {
                    Some(Variable::ChainHash(self.context.chain_hash))
                }
                Operation::LoadLocalNodeSecretFromContext => Some(Variable::PrivateKey(
                    self.context.local_node_secret.secret_bytes(),
                )),

                // -- Compute operations --
                Operation::DerivePoint => {
                    let key_bytes = resolve_private_key(&variables, instr.inputs[0]);
                    let sk = SecretKey::from_slice(&key_bytes).expect("valid private key");
                    let pk = PublicKey::from_secret_key(&secp, &sk);
                    Some(Variable::Point(pk))
                }

                Operation::ExtractAcceptChannel(field) => {
                    let ac = resolve_accept_channel(&variables, instr.inputs[0]);
                    Some(extract_accept_channel_field(ac, *field))
                }

                Operation::ExtractInvoice(field) => {
                    let invoice = resolve_invoice(&variables, instr.inputs[0]);
                    Some(extract_invoice_field(invoice, *field))
                }

                Operation::ExtractAcceptChannel2(field) => {
                    let ac = resolve_accept_channel2(&variables, instr.inputs[0]);
                    Some(extract_accept_channel2_field(ac, *field))
                }

                Operation::CreateFundingTransaction => {
                    let ft = create_funding_transaction(
                        &variables,
                        &instr.inputs,
                        &mut self.bitcoin_cli,
                    )?;
                    Some(Variable::FundingTransaction(ft))
                }

                Operation::DeriveTemporaryChannelIdV2 => {
                    let revocation_basepoint = resolve_pubkey(&variables, instr.inputs[0]);
                    Some(Variable::ChannelId(
                        ChannelId::v2_temporary_from_revocation_basepoint(&revocation_basepoint),
                    ))
                }

                Operation::DeriveChannelIdV2 => {
                    let ours = resolve_pubkey(&variables, instr.inputs[0]);
                    let theirs = resolve_pubkey(&variables, instr.inputs[1]);
                    Some(Variable::ChannelId(
                        ChannelId::v2_from_revocation_basepoints(&ours, &theirs),
                    ))
                }

                // -- Build operations --
                Operation::BuildOpenChannel => {
                    let oc = build_open_channel(&variables, &instr.inputs);
                    Some(Variable::OpenChannelMessage(oc))
                }

                Operation::BuildOpenChannel2 {
                    require_confirmed_inputs,
                } => {
                    let oc =
                        build_open_channel2(&variables, &instr.inputs, *require_confirmed_inputs);
                    Some(Variable::OpenChannel2Message(oc))
                }

                Operation::BuildChannelAnnouncement => {
                    let ca = build_channel_announcement(&variables, &instr.inputs);
                    let encoded = Message::ChannelAnnouncement(ca).encode();
                    Some(Variable::Message(encoded))
                }

                Operation::BuildNodeAnnouncement { rgb_color, alias } => {
                    let na = build_node_announcement(&variables, &instr.inputs, *rgb_color, *alias);
                    let encoded = Message::NodeAnnouncement(na).encode();
                    Some(Variable::Message(encoded))
                }

                Operation::BuildChannelUpdate => {
                    let cu = build_channel_update(&variables, &instr.inputs);
                    let encoded = Message::ChannelUpdate(cu).encode();
                    Some(Variable::Message(encoded))
                }

                Operation::BuildAnnouncementSignatures => {
                    let ann_sigs = build_announcement_signatures(&variables, &instr.inputs);
                    let encoded = Message::AnnouncementSignatures(ann_sigs).encode();
                    Some(Variable::Message(encoded))
                }

                // -- Act operations --
                Operation::SendMessage => {
                    let bytes = resolve_message(&variables, instr.inputs[0]);
                    self.send(bytes, start)?;
                    None
                }

                Operation::SendOpenChannel => {
                    let oc = resolve_open_channel_message(&variables, instr.inputs[0]);
                    record_send_open_channel(
                        &mut self.negotiations,
                        &mut self.revealed_pubkeys,
                        oc,
                        variables.len(),
                    );
                    let encoded = Message::OpenChannel(oc.clone()).encode();
                    self.send(&encoded, start)?;
                    Some(Variable::SentOpenChannel)
                }

                Operation::SendOpenChannel2 => {
                    let oc = resolve_open_channel2_message(&variables, instr.inputs[0]);
                    record_send_open_channel2(
                        &mut self.negotiations_v2,
                        &mut self.revealed_pubkeys,
                        oc,
                        variables.len(),
                    );
                    let encoded = Message::OpenChannel2(oc.clone()).encode();
                    self.send(&encoded, start)?;
                    Some(Variable::SentOpenChannel2)
                }

                Operation::SendFundingCreated => {
                    let fc = build_funding_created(
                        &variables,
                        &instr.inputs,
                        &mut self.channel_states,
                        &mut self.negotiations,
                        &self.mined_txids,
                    );
                    let encoded = Message::FundingCreated(fc).encode();
                    self.send(&encoded, start)?;
                    Some(Variable::SentFundingCreated)
                }

                Operation::SendChannelReady { include_alias } => {
                    let cr = build_channel_ready(
                        &variables,
                        &instr.inputs,
                        *include_alias,
                        &mut self.channel_states,
                        &mut self.revealed_pubkeys,
                        variables.len(),
                    );
                    let encoded = Message::ChannelReady(cr).encode();
                    self.send(&encoded, start)?;
                    None
                }

                Operation::SendUpdateAddHtlc => {
                    let add =
                        build_update_add_htlc(&variables, &instr.inputs, &mut self.channel_states);
                    let encoded = Message::UpdateAddHtlc(add).encode();
                    self.send(&encoded, start)?;
                    None
                }

                Operation::SendShutdown => {
                    let sd = build_shutdown(&variables, &instr.inputs, &mut self.channel_states);
                    let encoded = Message::Shutdown(sd).encode();
                    self.send(&encoded, start)?;
                    None
                }

                Operation::RecvAcceptChannel => {
                    consume_affine(
                        &mut variables,
                        instr.inputs[0],
                        instr.operation.input_types()[0],
                    );
                    log::debug!("[{:?}] RecvAcceptChannel: waiting", start.elapsed());
                    let ac: AcceptChannel = self.recv_bolt(RECV_IDLE_TIMEOUT, start)?;
                    AcceptChannelOracle.evaluate(&AcceptChannelContext {
                        accept_channel: &ac,
                        negotiation: self.negotiations.get(&ac.temporary_channel_id),
                        negotiated_features: &self.context.negotiated_features,
                        revealed_pubkeys: &self.revealed_pubkeys,
                    })?;
                    record_recv_accept_channel(
                        &mut self.negotiations,
                        &mut self.revealed_pubkeys,
                        &ac,
                    );
                    Some(Variable::AcceptChannel(ac))
                }

                Operation::RecvAcceptChannel2 => {
                    consume_affine(
                        &mut variables,
                        instr.inputs[0],
                        instr.operation.input_types()[0],
                    );
                    log::debug!("[{:?}] RecvAcceptChannel2: waiting", start.elapsed());
                    let ac: AcceptChannel2 = self.recv_bolt(RECV_IDLE_TIMEOUT, start)?;
                    // TODO: Record the target's pubkeys in `revealed_pubkeys`
                    // once an `accept_channel2` oracle checks them for reuse.
                    record_recv_accept_channel2(&mut self.negotiations_v2, &ac);
                    Some(Variable::AcceptChannel2(ac))
                }

                Operation::RecvFundingSigned => {
                    consume_affine(
                        &mut variables,
                        instr.inputs[0],
                        instr.operation.input_types()[0],
                    );
                    log::debug!("[{:?}] RecvFundingSigned: waiting", start.elapsed());
                    let fs: FundingSigned = self.recv_bolt(RECV_IDLE_TIMEOUT, start)?;
                    FundingSignedOracle.evaluate(&FundingSignedContext {
                        funding_signed: &fs,
                        channel: self.channel_states.get(&fs.channel_id),
                    })?;
                    record_recv_funding_signed(&mut self.channel_states, &fs);
                    Some(Variable::ChannelId(fs.channel_id))
                }

                Operation::RecvChannelReady => {
                    if is_channel_ready_expected(&self.channel_states, &mut self.bitcoin_cli) {
                        log::debug!("[{:?}] RecvChannelReady: waiting", start.elapsed());
                        // `channel_ready` is handled implicitly inside
                        // `recv_bolt`, so no further handling is needed here.
                        self.recv_bolt::<ChannelReady>(RECV_CHANNEL_READY_TIMEOUT, start)?;
                    }
                    None
                }

                Operation::RecvShutdown => {
                    let mut scriptpubkey = Vec::new();
                    if is_shutdown_expected(&self.channel_states) {
                        log::debug!("[{:?}] RecvShutdown: waiting", start.elapsed());
                        // `shutdown` is handled implicitly inside `recv_bolt`, so it is
                        // already recorded into its channel's state.
                        let sd = self.recv_bolt::<Shutdown>(RECV_IDLE_TIMEOUT, start)?;
                        scriptpubkey = sd.scriptpubkey;
                    }
                    Some(Variable::Bytes(scriptpubkey))
                }

                Operation::MineBlocks(v) => {
                    // Clear the private mempool and mine the requested blocks,
                    // adding those transactions to the first block.
                    let private_mempool: Vec<String> = std::mem::take(&mut self.private_mempool)
                        .into_iter()
                        .map(|(_, hex)| hex)
                        .collect();
                    self.bitcoin_cli.mine_blocks(*v, &private_mempool);
                    self.rpc.chain_sync();
                    self.mined_txids.extend(self.unmined_txids.drain());
                    log::debug!("[{:?}] MineBlocks: mined {} block(s)", start.elapsed(), v);
                    None
                }

                Operation::BroadcastTransaction => {
                    let ft = resolve_funding_transaction(&variables, instr.inputs[0]);
                    let txid = ft.tx.compute_txid();
                    log::debug!(
                        "[{:?}] BroadcastTransaction: txid={}",
                        start.elapsed(),
                        txid
                    );
                    // Queue transactions rejected by the mempool in the private
                    // mempool so they can be mined later. Dedup on txid so the
                    // same transaction broadcast again before then is queued
                    // once, regardless of any change to its signed hex.
                    if let Some(hex) = self.bitcoin_cli.sign_and_broadcast_tx(&ft.tx)
                        && !self.private_mempool.iter().any(|(t, _)| *t == txid)
                    {
                        self.private_mempool.push((txid, hex));
                    }
                    self.unmined_txids.insert(txid);
                    None
                }

                Operation::CreateInvoice => {
                    let bolt11 = self.rpc.create_invoice()?;
                    log::debug!("[{:?}] CreateInvoice: bolt11={}", start.elapsed(), bolt11);
                    let invoice = Invoice::decode(&bolt11)
                        .map_err(|e| Violation::InvalidInvoice(bolt11, e))?;
                    Some(Variable::Invoice(invoice))
                }

                Operation::LookupShortChannelId => {
                    let ft = resolve_funding_transaction(&variables, instr.inputs[0]);
                    let txid = ft.tx.compute_txid();
                    // Fall back to a sentinel SCID when the transaction is
                    // unknown to the node or still in the mempool (e.g. a
                    // mutator dropped `MineBlocks`). The resulting gossip
                    // message will simply fail on-chain validation, which is
                    // the intended fuzzing behaviour for a valid but
                    // unconfirmed program.
                    let scid = lookup_short_channel_id(
                        &mut self.bitcoin_cli,
                        OutPoint::new(txid, ft.vout),
                    )
                    .unwrap_or_default();
                    log::debug!(
                        "[{:?}] LookupShortChannelId: txid={} scid={}",
                        start.elapsed(),
                        txid,
                        scid,
                    );
                    Some(Variable::ShortChannelId(scid))
                }
            };

            variables.push(result);
        }

        Ok(())
    }

    /// Logs an encoded message as `sending`, then sends it to the target.
    ///
    /// # Errors
    ///
    /// Returns any error from sending the message.
    fn send(&mut self, msg: &[u8], start: std::time::Instant) -> Result<(), ExecuteError> {
        log::debug!("[{:?}] sending {}", start.elapsed(), describe_encoded(msg));
        self.conn.send_message(msg)?;
        Ok(())
    }

    /// Receives and decodes the next message, requiring it to be an `M`.
    ///
    /// Implicitly handled messages are recorded by [`Self::handle_implicit`].
    /// Those that are not an `M` are skipped, while receiving continues.
    ///
    /// # Errors
    ///
    /// Returns [`ExecuteError::UnexpectedMessage`] if the received message is
    /// neither an `M` nor implicitly handled, or any error from
    /// [`recv_non_ping`] or [`Self::handle_implicit`].
    fn recv_bolt<M: FromMessage>(
        &mut self,
        timeout: Duration,
        start: std::time::Instant,
    ) -> Result<M, ExecuteError> {
        loop {
            let msg = recv_non_ping(&mut self.conn, timeout, start)?;
            let was_implicitly_handled = self.handle_implicit(&msg)?;
            let got = msg.msg_type();
            if let Some(m) = M::from_message(msg) {
                return Ok(m);
            }
            // A non-`M` message is skipped only if it was implicitly recorded,
            // and is otherwise unexpected.
            if !was_implicitly_handled {
                return Err(ExecuteError::UnexpectedMessage {
                    expected: M::TYPE,
                    got,
                });
            }
        }
    }

    /// Handles `msg` if it is one the executor processes implicitly: evaluates
    /// its oracle, then records it into the executor's tracking state. See each
    /// message's `record_*` function for the state it records. Returns `true`
    /// if `msg` was handled, `false` otherwise.
    ///
    /// This currently includes:
    /// - `channel_ready`
    /// - `shutdown`
    ///
    /// # Errors
    ///
    /// Returns [`ExecuteError::Violation`] if the message's oracle reports one.
    fn handle_implicit(&mut self, msg: &Message) -> Result<bool, ExecuteError> {
        match msg {
            Message::ChannelReady(cr) => {
                let channel = self.channel_states.get(&cr.channel_id);
                // TODO: Both lookups below call `getrawtransaction`. Returning
                // confirmations alongside the block position would save one RPC.
                let funding_outpoint = channel
                    .filter(|c| c.is_funding_outpoint_valid)
                    .map(|c| c.config.funding_outpoint);
                let funding_confirmations = funding_outpoint.map_or(0, |o| {
                    self.bitcoin_cli.get_transaction_confirmations(o.txid)
                });
                let funding_scid = funding_outpoint
                    .and_then(|o| lookup_short_channel_id(&mut self.bitcoin_cli, o));
                ChannelReadyOracle.evaluate(&ChannelReadyContext {
                    channel_ready: cr,
                    channel,
                    negotiated_features: &self.context.negotiated_features,
                    revealed_pubkeys: &self.revealed_pubkeys,
                    funding_confirmations,
                    revealed_scids: &self.revealed_scids,
                    funding_scid,
                })?;
                record_recv_channel_ready(
                    &mut self.channel_states,
                    &mut self.revealed_pubkeys,
                    &mut self.revealed_scids,
                    funding_scid,
                    cr,
                );
                Ok(true)
            }
            Message::Shutdown(sd) => {
                // TODO: judge received `shutdown`s with an oracle here. It must reject one:
                // * for an untracked channel
                // * for a channel whose `funding_signed` we haven't received yet
                // * for a channel we already received a `shutdown` on
                // * with a `scriptpubkey` in a form the negotiated features disallow
                // * with a `scriptpubkey` differing from a non-zero-length upfront shutdown
                //   script the target sent in `accept_channel` if both advertised the feature
                // * sent while updates are pending on our commitment transaction, once we track
                //   updates the target sends
                record_recv_shutdown(&mut self.channel_states, sd);
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

// -- Variable resolution --
//
// Each resolver looks up a variable by index and checks its type, panicking on
// any invariant violation. Any panic from a resolver indicates that either our
// custom mutators aren't being used or that there's a bug in our custom
// mutators or generators.

fn resolve(variables: &[Option<Variable>], index: usize) -> &Variable {
    let slot = variables
        .get(index)
        .unwrap_or_else(|| panic!("variable {index} out of bounds (have {})", variables.len()));
    slot.as_ref()
        .unwrap_or_else(|| panic!("variable {index} is void"))
}

/// Panics with a diagnostic naming the variable slot, the [`VariableType`] an
/// operation required, and the type actually found there.
fn type_mismatch(index: usize, expected: VariableType, actual: VariableType) -> ! {
    panic!("variable {index}: expected {expected:?}, got {actual:?}")
}

/// Defines a resolver for a single [`Variable`] variant, panicking on a type
/// mismatch. A `&T` return type borrows the payload from the variable slice;
/// any other return type copies it out.
macro_rules! define_resolver {
    ($name:ident, $variant:ident, &$ret:ty) => {
        fn $name(variables: &[Option<Variable>], index: usize) -> &$ret {
            match resolve(variables, index) {
                Variable::$variant(v) => v,
                other => type_mismatch(index, VariableType::$variant, other.var_type()),
            }
        }
    };
    ($name:ident, $variant:ident, $ret:ty) => {
        fn $name(variables: &[Option<Variable>], index: usize) -> $ret {
            match resolve(variables, index) {
                Variable::$variant(v) => *v,
                other => type_mismatch(index, VariableType::$variant, other.var_type()),
            }
        }
    };
}

define_resolver!(resolve_amount, Amount, u64);
define_resolver!(resolve_feerate, FeeratePerKw, u32);
define_resolver!(resolve_block_height, BlockHeight, u32);
define_resolver!(resolve_forwarding_fee, ForwardingFee, u32);
define_resolver!(resolve_timestamp, Timestamp, u32);
define_resolver!(resolve_u16, U16, u16);
define_resolver!(resolve_u8, U8, u8);
define_resolver!(resolve_bytes, Bytes, &[u8]);
define_resolver!(resolve_features, Features, &[u8]);
define_resolver!(resolve_chain_hash, ChainHash, [u8; 32]);
define_resolver!(resolve_channel_id, ChannelId, ChannelId);
define_resolver!(resolve_htlc_id, HtlcId, u64);
define_resolver!(resolve_payment_field, PaymentField, [u8; 32]);
define_resolver!(resolve_pubkey, Point, PublicKey);
define_resolver!(resolve_short_channel_id, ShortChannelId, ShortChannelId);
define_resolver!(resolve_private_key, PrivateKey, [u8; 32]);
define_resolver!(resolve_message, Message, &[u8]);
define_resolver!(
    resolve_open_channel_message,
    OpenChannelMessage,
    &OpenChannel
);
define_resolver!(resolve_accept_channel, AcceptChannel, &AcceptChannel);
define_resolver!(
    resolve_open_channel2_message,
    OpenChannel2Message,
    &OpenChannel2
);
define_resolver!(resolve_accept_channel2, AcceptChannel2, &AcceptChannel2);
define_resolver!(
    resolve_funding_transaction,
    FundingTransaction,
    &FundingTransaction
);
define_resolver!(resolve_invoice, Invoice, &Invoice);

/// Consumes an affine variable, leaving its slot void so it cannot be used
/// again.
fn consume_affine(variables: &mut [Option<Variable>], index: usize, expected: VariableType) {
    assert!(
        expected.is_affine(),
        "consume_affine called with non-affine type {expected:?}; voiding the slot would break later reads"
    );
    let actual = resolve(variables, index).var_type();
    if actual != expected {
        type_mismatch(index, expected, actual);
    }
    variables[index] = None;
}

// -- Operation handlers --

/// Create a funding transaction by querying the bitcoind for UTXOs and a
/// change address, then calling [`build_funding_transaction`]. Locks the
/// selected inputs so a subsequently built transaction cannot reselect them.
fn create_funding_transaction(
    variables: &[Option<Variable>],
    inputs: &[usize],
    cli: &mut impl BitcoinRpc,
) -> Result<FundingTransaction, ExecuteError> {
    let opener_pubkey = resolve_pubkey(variables, inputs[0]);
    let acceptor_pubkey = resolve_pubkey(variables, inputs[1]);
    let funding_satoshis = resolve_amount(variables, inputs[2]);
    let feerate_per_kw = resolve_feerate(variables, inputs[3]);

    // Query wallet state from bitcoind for coin selection and change.
    let utxos = cli.get_utxos();
    let change_spk = cli.get_new_address_script_pubkey();

    // Create the funding transaction.
    let funding = build_funding_transaction(
        &opener_pubkey,
        &acceptor_pubkey,
        funding_satoshis,
        feerate_per_kw,
        utxos,
        change_spk,
    )?;

    // Lock the selected inputs so a subsequently built transaction does not
    // reselect the same UTXOs.
    let selected: Vec<OutPoint> = funding
        .tx
        .input
        .iter()
        .map(|txin| txin.previous_output)
        .collect();
    cli.lock_utxos(&selected);

    Ok(funding)
}

/// Builds an `OpenChannel` from 20 input variables (wire order).
fn build_open_channel(variables: &[Option<Variable>], inputs: &[usize]) -> OpenChannel {
    OpenChannel {
        chain_hash: resolve_chain_hash(variables, inputs[0]),
        temporary_channel_id: resolve_channel_id(variables, inputs[1]),
        funding_satoshis: resolve_amount(variables, inputs[2]),
        push_msat: resolve_amount(variables, inputs[3]),
        dust_limit_satoshis: resolve_amount(variables, inputs[4]),
        max_htlc_value_in_flight_msat: resolve_amount(variables, inputs[5]),
        channel_reserve_satoshis: resolve_amount(variables, inputs[6]),
        htlc_minimum_msat: resolve_amount(variables, inputs[7]),
        feerate_per_kw: resolve_feerate(variables, inputs[8]),
        to_self_delay: resolve_u16(variables, inputs[9]),
        max_accepted_htlcs: resolve_u16(variables, inputs[10]),
        funding_pubkey: resolve_pubkey(variables, inputs[11]),
        revocation_basepoint: resolve_pubkey(variables, inputs[12]),
        payment_basepoint: resolve_pubkey(variables, inputs[13]),
        delayed_payment_basepoint: resolve_pubkey(variables, inputs[14]),
        htlc_basepoint: resolve_pubkey(variables, inputs[15]),
        first_per_commitment_point: resolve_pubkey(variables, inputs[16]),
        channel_flags: resolve_u8(variables, inputs[17]),
        tlvs: OpenChannelTlvs {
            // Always send the TLV: a zero-length value is the BOLT 2 opt-out
            // signal when option_upfront_shutdown_script is negotiated.
            // Omitting it is a protocol violation in that case. Including if
            // not negotiated is not.
            upfront_shutdown_script: Some(resolve_bytes(variables, inputs[18]).to_vec()),
            channel_type: nonempty_or_none(resolve_features(variables, inputs[19])),
        },
    }
}

/// Builds an `OpenChannel2` from 21 input variables (wire order).
fn build_open_channel2(
    variables: &[Option<Variable>],
    inputs: &[usize],
    require_confirmed_inputs: bool,
) -> OpenChannel2 {
    OpenChannel2 {
        chain_hash: resolve_chain_hash(variables, inputs[0]),
        temporary_channel_id: resolve_channel_id(variables, inputs[1]),
        funding_feerate_perkw: resolve_feerate(variables, inputs[2]),
        commitment_feerate_perkw: resolve_feerate(variables, inputs[3]),
        funding_satoshis: resolve_amount(variables, inputs[4]),
        dust_limit_satoshis: resolve_amount(variables, inputs[5]),
        max_htlc_value_in_flight_msat: resolve_amount(variables, inputs[6]),
        htlc_minimum_msat: resolve_amount(variables, inputs[7]),
        to_self_delay: resolve_u16(variables, inputs[8]),
        max_accepted_htlcs: resolve_u16(variables, inputs[9]),
        locktime: resolve_block_height(variables, inputs[10]),
        funding_pubkey: resolve_pubkey(variables, inputs[11]),
        revocation_basepoint: resolve_pubkey(variables, inputs[12]),
        payment_basepoint: resolve_pubkey(variables, inputs[13]),
        delayed_payment_basepoint: resolve_pubkey(variables, inputs[14]),
        htlc_basepoint: resolve_pubkey(variables, inputs[15]),
        first_per_commitment_point: resolve_pubkey(variables, inputs[16]),
        second_per_commitment_point: resolve_pubkey(variables, inputs[17]),
        channel_flags: resolve_u8(variables, inputs[18]),
        tlvs: OpenChannel2Tlvs {
            upfront_shutdown_script: Some(resolve_bytes(variables, inputs[19]).to_vec()),
            channel_type: nonempty_or_none(resolve_features(variables, inputs[20])),
            require_confirmed_inputs,
        },
    }
}

/// Builds a `funding_created` message from 4 input variables.
///
/// Channel parameters are read from the negotiated `open_channel` and
/// `accept_channel` messages recorded in `negotiations`, ensuring the
/// commitment is built from the negotiated values. `mined_txids` is used to
/// determine whether the funding transaction has already been mined.
///
/// If the negotiation for `temporary_channel_id` is incomplete, emits a
/// `funding_created` with the derived outpoint and an all-zero signature.
///
/// # Panics
///
/// Panics if the negotiated parameters cannot form the initial commitments.
/// This should be unreachable: the commitments are only built once the
/// negotiation has an `accept_channel`, which is only recorded after
/// `AcceptChannelOracle` has validated the `open_channel` parameters.
fn build_funding_created(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    negotiations: &mut HashMap<TemporaryChannelId, PendingChannel>,
    mined_txids: &HashSet<Txid>,
) -> FundingCreated {
    let funding_tx = resolve_funding_transaction(variables, inputs[0]);
    let opener_funding_privkey_bytes = resolve_private_key(variables, inputs[1]);
    let opener_htlc_basepoint_privkey_bytes = resolve_private_key(variables, inputs[2]);
    let temporary_channel_id = resolve_channel_id(variables, inputs[3]);

    let funding_outpoint = OutPoint {
        txid: funding_tx.tx.compute_txid(),
        vout: funding_tx.vout,
    };
    let funding_output_index = u16::try_from(funding_outpoint.vout)
        .expect("funding output index of a funding tx must fit in u16");

    // Without both the recorded `open_channel` and the peer's `accept_channel`
    // we cannot build the commitment to sign, so fall back to an unsigned
    // `funding_created` and leave `channel_states` untouched.
    let Some(pending) = negotiations.get(&temporary_channel_id) else {
        return FundingCreated {
            temporary_channel_id,
            funding_txid: funding_outpoint.txid,
            funding_output_index,
            signature: Signature::from_compact(&[0u8; 64])
                .expect("zero bytes parse as a signature"),
        };
    };
    let open_channel = &pending.open_channel;
    let Some(accept_channel) = pending.accept_channel.as_ref() else {
        return FundingCreated {
            temporary_channel_id,
            funding_txid: funding_outpoint.txid,
            funding_output_index,
            signature: Signature::from_compact(&[0u8; 64])
                .expect("zero bytes parse as a signature"),
        };
    };

    let opener_funding_privkey =
        SecretKey::from_slice(&opener_funding_privkey_bytes).expect("valid private key");
    let opener_htlc_basepoint_privkey =
        SecretKey::from_slice(&opener_htlc_basepoint_privkey_bytes).expect("valid private key");

    let (config, commitments) =
        ChannelConfig::from_negotiation(open_channel, accept_channel, funding_outpoint)
            .expect("valid initial commitment amounts");
    let holder = HolderIdentity {
        side: Side::Opener,
        funding_privkey: opener_funding_privkey,
        htlc_basepoint_privkey: opener_htlc_basepoint_privkey,
    };
    let (signature, htlc_signatures) = config.sign_counterparty_commitment(&commitments, &holder);
    assert_eq!(
        htlc_signatures,
        Vec::<Signature>::new(),
        "Unexpected HTLCs in initial commitment transaction"
    );

    // Only track a new channel when this negotiation has not built a
    // `funding_created` yet. If it has, we are likely resending one for the
    // same `temporary_channel_id` with a different outpoint, which the target
    // may ignore (LND and Eclair currently do), leaving us tracking a channel
    // it never opened.
    //
    // This also means that building the same message again must not clobber a
    // channel whose state has already been established (and possibly advanced).
    if !pending.funding_built {
        let channel_id = ChannelId::v1_from_funding_outpoint(config.funding_outpoint);

        // Check whether the funding outpoint is valid and contains the
        // negotiated amount and funding script. If not, there is a good chance
        // the target will neither complete the funding flow nor send an error
        // message.
        let is_funding_outpoint_valid = funding_tx.matches_funding_output(
            &open_channel.funding_pubkey,
            &accept_channel.funding_pubkey,
            open_channel.funding_satoshis,
        );
        // TODO: Once we support sending malformed signatures, update this state
        // when constructing one so that the peer's acceptance can be detected
        // as a violation.
        let opener_funding_pubkey =
            PublicKey::from_secret_key(&Secp256k1::new(), &opener_funding_privkey);
        let sent_invalid_signature = opener_funding_pubkey != open_channel.funding_pubkey;

        channel_states.entry(channel_id).or_insert_with(|| {
            ChannelState::new(
                config,
                holder,
                commitments,
                is_funding_outpoint_valid,
                mined_txids.contains(&funding_outpoint.txid),
                sent_invalid_signature,
            )
        });
    }

    // Mark this negotiation as having built `funding_created`. It is retained
    // so repeated `funding_created` messages can still be built, but a later
    // `open_channel` reusing this `temporary_channel_id` starts a fresh
    // negotiation.
    if let Some(pending) = negotiations.get_mut(&temporary_channel_id) {
        pending.funding_built = true;
    }

    FundingCreated {
        temporary_channel_id,
        funding_txid: funding_outpoint.txid,
        funding_output_index,
        signature,
    }
}

/// Builds a `ChannelReady` from 3 input variables (wire order).
///
/// `instruction` is the index of the `SendChannelReady` instruction, recorded
/// as the origin of the `second_per_commitment_point` we reveal.
fn build_channel_ready(
    variables: &[Option<Variable>],
    inputs: &[usize],
    include_alias: bool,
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    instruction: usize,
) -> ChannelReady {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let second_per_commitment_point = resolve_pubkey(variables, inputs[1]);
    let short_channel_id = include_alias.then(|| resolve_short_channel_id(variables, inputs[2]));

    // Record the holder's next per-commitment point from the first locally-sent
    // `channel_ready`'s `second_per_commitment_point`. We only do so when the
    // channel is tracked, the holder's commitment number is still 0, and the
    // point is not yet recorded: `channel_ready` may be resent, but BOLT peers
    // ignore redundant ones, so recording a resend would leave us with the wrong
    // point and make us reject a valid received commitment signature as invalid.
    if let Some(state) = channel_states.get_mut(&channel_id)
        && state.holder_commitment_state().commitment_number == 0
    {
        let next_point = state.next_holder_per_commitment_point_mut();
        if next_point.is_none() {
            *next_point = Some(second_per_commitment_point);
        }
    }

    // Record the sent `second_per_commitment_point` as ours, whether or not the
    // channel state above is updated. We may send a pubkey many times, but only
    // its first origin is recorded.
    revealed_pubkeys
        .entry(second_per_commitment_point)
        .or_insert(KeyOrigin::Ours { instruction });

    ChannelReady {
        channel_id,
        second_per_commitment_point,
        tlvs: ChannelReadyTlvs { short_channel_id },
    }
}

/// Builds an `UpdateAddHtlc` from 8 input variables (wire order).
///
/// If the channel identified by `channel_id` is tracked, the HTLC offered by
/// the holder is queued for the counterparty's next commitment, otherwise the
/// message is built without updating any state.
fn build_update_add_htlc(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &mut HashMap<ChannelId, ChannelState>,
) -> UpdateAddHtlc {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let id = resolve_htlc_id(variables, inputs[1]);
    let amount_msat = resolve_amount(variables, inputs[2]);
    let payment_hash = resolve_payment_field(variables, inputs[3]);
    let cltv_expiry = resolve_block_height(variables, inputs[4]);
    let session_key_bytes = resolve_private_key(variables, inputs[5]);
    let node_id = resolve_pubkey(variables, inputs[6]);
    let payment_secret = resolve_payment_field(variables, inputs[7]);

    // Build a single-hop onion routing packet with `node_id` as the final hop.
    let session_key = SecretKey::from_slice(&session_key_bytes).expect("valid private key");
    let payload = HopPayload::receive(amount_msat, cltv_expiry, payment_secret, amount_msat);
    let onion = OnionBuilder::new(session_key)
        .associated_data(payment_hash)
        .hop(node_id, &payload)
        .build()
        .expect("valid single-hop onion");
    let onion_routing_packet: [u8; PAYMENT_ONION_PACKET_SIZE] = onion
        .packet
        .encode()
        .try_into()
        .expect("valid 1366-byte onion routing packet");

    // Queue the HTLC on the channel state if the channel is tracked. Otherwise,
    // the HTLC is still sent without updating any state.
    if let Some(state) = channel_states.get_mut(&channel_id) {
        let offerer = state.holder.side;
        state.queue_update(CommitmentUpdate::AddHtlc(Htlc {
            id,
            offerer,
            amount_msat,
            cltv_expiry,
            payment_hash,
        }));
    }

    UpdateAddHtlc {
        channel_id,
        id,
        amount_msat,
        payment_hash,
        cltv_expiry,
        onion_routing_packet,
        tlvs: UpdateAddHtlcTlvs::default(),
    }
}

/// Builds a `Shutdown` message from 2 input variables (wire order).
fn build_shutdown(
    variables: &[Option<Variable>],
    inputs: &[usize],
    channel_states: &mut HashMap<ChannelId, ChannelState>,
) -> Shutdown {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let scriptpubkey = resolve_bytes(variables, inputs[1]).to_vec();

    if let Some(state) = channel_states.get_mut(&channel_id) {
        // TODO: Once we can receive `commitment_signed`, test that a `shutdown` sent
        // between receiving it and sending our `revoke_and_ack` still expects a reply.
        let sent_channel_ready = state.holder_commitment_state().commitment_number > 0
            || state.next_holder_per_commitment_point().is_some();
        let received_channel_ready = state.received_channel_ready_point.is_some();
        if sent_channel_ready && received_channel_ready {
            state.sent_shutdown_after_channel_ready_exchange = true;
        }
    }

    Shutdown::for_channel(channel_id, scriptpubkey)
}

/// Returns the short channel ID of the funding output `outpoint`, or `None` if
/// its transaction is unknown to the node or not yet confirmed.
fn lookup_short_channel_id(
    bitcoin_cli: &mut impl BitcoinRpc,
    outpoint: OutPoint,
) -> Option<ShortChannelId> {
    let pos = bitcoin_cli.get_transaction_block_position(outpoint.txid)?;
    let vout = u16::try_from(outpoint.vout).expect("funding output index fits in u16");
    Some(ShortChannelId::new(pos.block_height, pos.tx_index, vout))
}

/// Builds a signed `ChannelAnnouncement` from 7 input variables.
fn build_channel_announcement(
    variables: &[Option<Variable>],
    inputs: &[usize],
) -> ChannelAnnouncement {
    let features = resolve_features(variables, inputs[0]).to_vec();
    let chain_hash = resolve_chain_hash(variables, inputs[1]);
    let short_channel_id = resolve_short_channel_id(variables, inputs[2]);
    let node_sk_1_bytes = resolve_private_key(variables, inputs[3]);
    let node_sk_2_bytes = resolve_private_key(variables, inputs[4]);
    let bitcoin_sk_1_bytes = resolve_private_key(variables, inputs[5]);
    let bitcoin_sk_2_bytes = resolve_private_key(variables, inputs[6]);

    let node_sk_1 = SecretKey::from_slice(&node_sk_1_bytes).expect("valid private key");
    let node_sk_2 = SecretKey::from_slice(&node_sk_2_bytes).expect("valid private key");
    let bitcoin_sk_1 = SecretKey::from_slice(&bitcoin_sk_1_bytes).expect("valid private key");
    let bitcoin_sk_2 = SecretKey::from_slice(&bitcoin_sk_2_bytes).expect("valid private key");

    let secp = Secp256k1::new();
    let node_id_1 = PublicKey::from_secret_key(&secp, &node_sk_1);
    let node_id_2 = PublicKey::from_secret_key(&secp, &node_sk_2);
    let bitcoin_key_1 = PublicKey::from_secret_key(&secp, &bitcoin_sk_1);
    let bitcoin_key_2 = PublicKey::from_secret_key(&secp, &bitcoin_sk_2);

    let placeholder = Signature::from_compact(&[0u8; 64]).expect("zero bytes parse as a signature");
    let mut ca = ChannelAnnouncement {
        node_signature_1: placeholder,
        node_signature_2: placeholder,
        bitcoin_signature_1: placeholder,
        bitcoin_signature_2: placeholder,
        features,
        chain_hash,
        short_channel_id,
        node_id_1,
        node_id_2,
        bitcoin_key_1,
        bitcoin_key_2,
        extra: Vec::new(),
    };
    ca.sign(&node_sk_1, &node_sk_2, &bitcoin_sk_1, &bitcoin_sk_2);
    ca
}

/// Builds an `AnnouncementSignatures` message from 8 input variables.
///
/// Signs the `channel_announcement` body with our node and bitcoin secret keys
/// (inputs 4 and 6). The body is assembled with pubkeys sorted lexicographically
/// per BOLT 7 using the target's public keys (inputs 5 and 7) directly.
fn build_announcement_signatures(
    variables: &[Option<Variable>],
    inputs: &[usize],
) -> AnnouncementSignatures {
    let channel_id = resolve_channel_id(variables, inputs[0]);
    let features = resolve_features(variables, inputs[1]).to_vec();
    let chain_hash = resolve_chain_hash(variables, inputs[2]);
    let short_channel_id = resolve_short_channel_id(variables, inputs[3]);
    let node_sk_1_bytes = resolve_private_key(variables, inputs[4]);
    let node_id_2 = resolve_pubkey(variables, inputs[5]);
    let bitcoin_sk_1_bytes = resolve_private_key(variables, inputs[6]);
    let bitcoin_key_2 = resolve_pubkey(variables, inputs[7]);

    let node_sk_1 = SecretKey::from_slice(&node_sk_1_bytes).expect("valid private key");
    let bitcoin_sk_1 = SecretKey::from_slice(&bitcoin_sk_1_bytes).expect("valid private key");

    let secp = Secp256k1::new();
    let node_id_1 = PublicKey::from_secret_key(&secp, &node_sk_1);
    let bitcoin_key_1 = PublicKey::from_secret_key(&secp, &bitcoin_sk_1);

    // BOLT 7 requires node_id_1 < node_id_2 lexicographically (serialized
    // compressed form).  Sort the pubkeys so the body we sign is valid.
    let (n1, n2, bk1, bk2) = if node_id_1.serialize() <= node_id_2.serialize() {
        (node_id_1, node_id_2, bitcoin_key_1, bitcoin_key_2)
    } else {
        (node_id_2, node_id_1, bitcoin_key_2, bitcoin_key_1)
    };

    let placeholder = Signature::from_compact(&[0u8; 64]).expect("zero bytes parse as a signature");
    let ca = ChannelAnnouncement {
        node_signature_1: placeholder,
        node_signature_2: placeholder,
        bitcoin_signature_1: placeholder,
        bitcoin_signature_2: placeholder,
        features,
        chain_hash,
        short_channel_id,
        node_id_1: n1,
        node_id_2: n2,
        bitcoin_key_1: bk1,
        bitcoin_key_2: bk2,
        extra: Vec::new(),
    };

    // Sign the correctly-ordered body digest with our keys only.
    let digest = ca.signing_digest();
    let node_signature = secp.sign_ecdsa(&digest, &node_sk_1);
    let bitcoin_signature = secp.sign_ecdsa(&digest, &bitcoin_sk_1);

    AnnouncementSignatures {
        channel_id,
        short_channel_id,
        node_signature,
        bitcoin_signature,
    }
}

/// Builds a signed `NodeAnnouncement` from 4 input variables.
fn build_node_announcement(
    variables: &[Option<Variable>],
    inputs: &[usize],
    rgb_color: [u8; 3],
    alias: [u8; 32],
) -> NodeAnnouncement {
    let sk_bytes = resolve_private_key(variables, inputs[0]);
    let features = resolve_features(variables, inputs[1]).to_vec();
    let timestamp = resolve_timestamp(variables, inputs[2]);
    let addresses = resolve_bytes(variables, inputs[3]).to_vec();

    let sk = SecretKey::from_slice(&sk_bytes).expect("valid private key");
    let secp = Secp256k1::new();
    let node_id = PublicKey::from_secret_key(&secp, &sk);

    let mut na = NodeAnnouncement {
        signature: Signature::from_compact(&[0u8; 64]).expect("zero bytes parse as a signature"),
        features,
        timestamp,
        node_id,
        rgb_color,
        alias,
        addresses,
        extra: Vec::new(),
    };
    na.sign(&sk);
    na
}

/// Builds a signed `ChannelUpdate` from 11 input variables.
fn build_channel_update(variables: &[Option<Variable>], inputs: &[usize]) -> ChannelUpdate {
    let sk_bytes = resolve_private_key(variables, inputs[0]);
    let chain_hash = resolve_chain_hash(variables, inputs[1]);
    let short_channel_id = resolve_short_channel_id(variables, inputs[2]);
    let timestamp = resolve_timestamp(variables, inputs[3]);
    let message_flags = resolve_u8(variables, inputs[4]);
    let channel_flags = resolve_u8(variables, inputs[5]);
    let cltv_expiry_delta = resolve_u16(variables, inputs[6]);
    let htlc_minimum_msat = resolve_amount(variables, inputs[7]);
    let fee_base_msat = resolve_forwarding_fee(variables, inputs[8]);
    let fee_proportional_millionths = resolve_forwarding_fee(variables, inputs[9]);
    let htlc_maximum_msat = resolve_amount(variables, inputs[10]);

    let sk = SecretKey::from_slice(&sk_bytes).expect("valid private key");

    let mut cu = ChannelUpdate {
        signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[0u8; 64])
            .expect("zero bytes parse as a signature"),
        chain_hash,
        short_channel_id,
        timestamp,
        message_flags,
        channel_flags,
        cltv_expiry_delta,
        htlc_minimum_msat,
        fee_base_msat,
        fee_proportional_millionths,
        htlc_maximum_msat,
        extra: Vec::new(),
    };
    cu.sign(&sk);
    cu
}

/// Receives the next message of interest, auto-responding to pings and skipping
/// unknown odd-type and gossip messages. Every message but a ping is logged as
/// `received`, timed from `start`.
///
/// The read is bounded by `timeout`.
///
/// # Errors
///
/// Returns [`ExecuteError::PeerError`] on a received `error`, or any error from
/// receiving or decoding the message.
#[allow(clippy::similar_names)] // ping and pong are canonical names
fn recv_non_ping(
    conn: &mut impl Connection,
    timeout: Duration,
    start: std::time::Instant,
) -> Result<Message, ExecuteError> {
    let previous = conn.read_timeout()?;
    conn.set_read_timeout(Some(timeout))?;

    let result: Result<Message, ExecuteError> = (|| loop {
        let msg_bytes = conn.recv_message()?;
        let msg = Message::decode(&msg_bytes)?;
        if let Message::Ping(ping) = &msg {
            let pong = Message::Pong(Pong::respond_to(ping)).encode();
            conn.send_message(&pong)?;
            continue;
        }
        log::debug!("[{:?}] received {}", start.elapsed(), describe(&msg));
        match msg {
            // Skip unknown odd-type messages.
            //
            // TODO: Gossip messages are not currently consumed by any scenario,
            // so skip them for now. Revisit this once we want to extract their
            // fields.
            Message::Unknown { .. }
            | Message::ChannelAnnouncement(_)
            | Message::NodeAnnouncement(_)
            | Message::ChannelUpdate(_)
            | Message::AnnouncementSignatures(_)
            | Message::QueryShortChannelIds(_)
            | Message::ReplyShortChannelIdsEnd(_)
            | Message::GossipTimestampFilter(_) => {}
            // Surface the received error message.
            Message::Error(e) => return Err(ExecuteError::PeerError(e)),
            other => return Ok(other),
        }
    })();

    // Ignore a restore failure so the receive's own result is surfaced.
    let _ = conn.set_read_timeout(previous);
    result
}

/// Returns `true` if the target owes us a `channel_ready` message.
///
/// A `channel_ready` is expected when a tracked channel has not yet received
/// one, the advertised funding outpoint pays the negotiated funding output, the
/// funding transaction was mined only after we sent `funding_created`, we have
/// not sent a signature the peer is required to reject, and it has at least
/// `minimum_depth` confirmations (as specified in the received
/// `accept_channel`).
fn is_channel_ready_expected(
    channel_states: &HashMap<ChannelId, ChannelState>,
    bitcoin_cli: &mut impl BitcoinRpc,
) -> bool {
    channel_states.values().any(|state| {
        state.received_channel_ready_point.is_none()
            && state.is_funding_outpoint_valid
            && !state.was_funding_mined_prematurely
            && !state.sent_invalid_signature
            && bitcoin_cli.get_transaction_confirmations(state.config.funding_outpoint.txid)
                >= state.config.minimum_depth
    })
}

/// Returns `true` if some tracked channel is awaiting a reply to our `shutdown`:
/// we sent one there after both sides sent `channel_ready`, the target
/// has not replied yet, and no updates are outstanding on our commitment.
fn is_shutdown_expected(channel_states: &HashMap<ChannelId, ChannelState>) -> bool {
    channel_states.values().any(|state| {
        // TODO: Once we can receive the target's updates and `commitment_signed`,
        // test that updates outstanding on our commitment make `RecvShutdown` a no-op.
        let holder = state.holder_commitment_updates();
        state.sent_shutdown_after_channel_ready_exchange
            && state.received_shutdown_script.is_none()
            && holder.pending_commit.is_empty()
            && holder.pending_revoke.is_empty()
    })
}

/// Records a sent `open_channel`, keyed by `temporary_channel_id`, so the
/// funding flow can build commitments from the values actually put on the wire.
///
/// If a negotiation for the same `temporary_channel_id` is still in progress,
/// it is left untouched, preserving the first `open_channel`. Once a
/// `funding_created` has been built, it is overwritten, allowing the
/// `temporary_channel_id` to be reused for a new negotiation.
///
/// Either way, all six pubkeys are recorded in `revealed_pubkeys` as ours,
/// keeping only the first origin of each. `instruction` is the index of the
/// `SendOpenChannel` instruction.
fn record_send_open_channel(
    negotiations: &mut HashMap<TemporaryChannelId, PendingChannel>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    open_channel: &OpenChannel,
    instruction: usize,
) {
    // Record the sent pubkeys as ours, whether or not the negotiation below is
    // updated. We may send a pubkey many times but only its first origin is
    // recorded.
    for pubkey in open_channel.pubkeys() {
        revealed_pubkeys
            .entry(pubkey)
            .or_insert(KeyOrigin::Ours { instruction });
    }

    if negotiations
        .get(&open_channel.temporary_channel_id)
        .is_some_and(|pending| !pending.funding_built)
    {
        return;
    }

    negotiations.insert(
        open_channel.temporary_channel_id,
        PendingChannel {
            open_channel: open_channel.clone(),
            accept_channel: None,
            funding_built: false,
        },
    );
}

/// Records a sent `open_channel2` in `negotiations_v2`, and its seven pubkeys
/// in `revealed_pubkeys` as ours, keeping only the first origin of each.
/// `instruction` is the index of the `SendOpenChannel2` instruction.
///
/// A reused `temporary_channel_id` keeps the first negotiation until its
/// `accept_channel2` arrives, then starts a new one: from there the channel is
/// known by the `channel_id` derived from both revocation basepoints.
fn record_send_open_channel2(
    negotiations_v2: &mut HashMap<TemporaryChannelId, PendingChannelV2>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    open_channel2: &OpenChannel2,
    instruction: usize,
) {
    for pubkey in open_channel2.pubkeys() {
        revealed_pubkeys
            .entry(pubkey)
            .or_insert(KeyOrigin::Ours { instruction });
    }

    if negotiations_v2
        .get(&open_channel2.temporary_channel_id)
        .is_some_and(|pending| pending.accept_channel2.is_none())
    {
        return;
    }

    negotiations_v2.insert(
        open_channel2.temporary_channel_id,
        PendingChannelV2 {
            open_channel2: open_channel2.clone(),
            accept_channel2: None,
        },
    );
}

/// Pairs a received `accept_channel2` with the recorded `open_channel2` of the
/// same `temporary_channel_id`.
///
/// Ignores one whose `temporary_channel_id` we never sent, and a repeated one,
/// keeping the first.
///
/// TODO: Report both as violations from an `accept_channel2` oracle, as
/// `AcceptChannelOracle` does for v1.
fn record_recv_accept_channel2(
    negotiations_v2: &mut HashMap<TemporaryChannelId, PendingChannelV2>,
    accept_channel2: &AcceptChannel2,
) {
    let id = accept_channel2.temporary_channel_id;
    match negotiations_v2.get_mut(&id) {
        Some(PendingChannelV2 {
            accept_channel2: accepted @ None,
            ..
        }) => *accepted = Some(accept_channel2.clone()),
        Some(_) => log::debug!("ignored accept_channel2 for {id}: already accepted"),
        None => log::debug!("ignored accept_channel2 for {id}: no open_channel2 sent"),
    }
}

/// Pairs a received `accept_channel` with the recorded `open_channel` of the
/// same `temporary_channel_id`, and records its pubkeys in `revealed_pubkeys`.
///
/// # Panics
///
/// Panics if no matching `open_channel` exists. This should be unreachable, as
/// `AcceptChannelOracle` reports such messages as a [`Violation`].
fn record_recv_accept_channel(
    negotiations: &mut HashMap<TemporaryChannelId, PendingChannel>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    accept_channel: &AcceptChannel,
) {
    negotiations
        .get_mut(&accept_channel.temporary_channel_id)
        .expect("AcceptChannelOracle guaranteed this temporary_channel_id exists")
        .accept_channel = Some(accept_channel.clone());

    let channel = accept_channel.temporary_channel_id;
    // Static pubkeys may recur across channels, so keep the first origin.
    for (field, pubkey) in accept_channel.static_pubkeys() {
        revealed_pubkeys
            .entry(pubkey)
            .or_insert(KeyOrigin::TargetStatic { channel, field });
    }
    // A per-commitment point is unique, so record its only origin.
    revealed_pubkeys.insert(
        accept_channel.first_per_commitment_point,
        KeyOrigin::TargetPcp {
            channel,
            commitment_number: 0,
        },
    );
}

/// Records that a `funding_signed` has been accepted for its channel.
///
/// # Panics
///
/// Panics if no matching channel exists. This should be unreachable, as
/// `FundingSignedOracle` reports such messages as a [`Violation`].
fn record_recv_funding_signed(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    funding_signed: &FundingSigned,
) {
    channel_states
        .get_mut(&funding_signed.channel_id)
        .expect("FundingSignedOracle guaranteed this channel_id exists")
        .funding_signed_received = true;
}

/// Records a received `channel_ready`'s `second_per_commitment_point` as the
/// counterparty's next per-commitment point on the channel it identifies, and
/// in `revealed_pubkeys` as a per-commitment point the target revealed.
///
/// # Panics
///
/// Panics if no matching channel state exists. This should be unreachable, as
/// `ChannelReadyOracle` reports such messages as a [`Violation`].
fn record_recv_channel_ready(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    revealed_pubkeys: &mut HashMap<PublicKey, KeyOrigin>,
    revealed_scids: &mut HashMap<ShortChannelId, ChannelId>,
    funding_scid: Option<ShortChannelId>,
    channel_ready: &ChannelReady,
) {
    let state = channel_states
        .get_mut(&channel_ready.channel_id)
        .expect("ChannelReadyOracle guaranteed this channel_id exists");

    // Record the advertised alias and the channel's real `short_channel_id` as
    // owned by this channel, so `ChannelReadyOracle` can reject a later reuse
    // by another channel.
    if let Some(alias) = channel_ready.tlvs.short_channel_id {
        revealed_scids.insert(alias, channel_ready.channel_id);
    }
    if let Some(real_scid) = funding_scid {
        revealed_scids.insert(real_scid, channel_ready.channel_id);
    }

    // Only the first `channel_ready` sets these. `ChannelReadyOracle` checks
    // resends against its point, and a resend's point is stale once the
    // commitment state advances, so it must not overwrite the next point.
    if state.received_channel_ready_point.is_none() {
        state.received_channel_ready_point = Some(channel_ready.second_per_commitment_point);
        *state.next_counterparty_per_commitment_point_mut() =
            Some(channel_ready.second_per_commitment_point);
    }

    // Record the `second_per_commitment_point` as a per-commitment point the
    // target revealed, for commitment number 1. It is unique, so record its
    // only origin.
    revealed_pubkeys.insert(
        channel_ready.second_per_commitment_point,
        KeyOrigin::TargetPcp {
            channel: channel_ready.channel_id,
            commitment_number: 1,
        },
    );
}

/// Records a received `shutdown`'s `scriptpubkey` in its channel's state.
///
/// Only the first one is kept. A `shutdown` for a channel we do not track is not
/// recorded.
fn record_recv_shutdown(
    channel_states: &mut HashMap<ChannelId, ChannelState>,
    shutdown: &Shutdown,
) {
    if let Some(state) = channel_states.get_mut(&shutdown.channel_id) {
        // TODO: a second `shutdown` on the same channel violates BOLT 2 and is dropped
        // here unjudged until we have a shutdown oracle
        state
            .received_shutdown_script
            .get_or_insert_with(|| shutdown.scriptpubkey.clone());
    }
}

/// Extracts a field from a parsed `accept_channel` message.
fn extract_accept_channel_field(ac: &AcceptChannel, field: AcceptChannelField) -> Variable {
    match field {
        AcceptChannelField::TemporaryChannelId => Variable::ChannelId(ac.temporary_channel_id),
        AcceptChannelField::DustLimitSatoshis => Variable::Amount(ac.dust_limit_satoshis),
        AcceptChannelField::MaxHtlcValueInFlightMsat => {
            Variable::Amount(ac.max_htlc_value_in_flight_msat)
        }
        AcceptChannelField::ChannelReserveSatoshis => Variable::Amount(ac.channel_reserve_satoshis),
        AcceptChannelField::HtlcMinimumMsat => Variable::Amount(ac.htlc_minimum_msat),
        AcceptChannelField::MinimumDepth => Variable::BlockHeight(ac.minimum_depth),
        AcceptChannelField::ToSelfDelay => Variable::U16(ac.to_self_delay),
        AcceptChannelField::MaxAcceptedHtlcs => Variable::U16(ac.max_accepted_htlcs),
        AcceptChannelField::FundingPubkey => Variable::Point(ac.funding_pubkey),
        AcceptChannelField::RevocationBasepoint => Variable::Point(ac.revocation_basepoint),
        AcceptChannelField::PaymentBasepoint => Variable::Point(ac.payment_basepoint),
        AcceptChannelField::DelayedPaymentBasepoint => {
            Variable::Point(ac.delayed_payment_basepoint)
        }
        AcceptChannelField::HtlcBasepoint => Variable::Point(ac.htlc_basepoint),
        AcceptChannelField::FirstPerCommitmentPoint => {
            Variable::Point(ac.first_per_commitment_point)
        }
        AcceptChannelField::UpfrontShutdownScript => {
            Variable::Bytes(ac.tlvs.upfront_shutdown_script.clone().unwrap_or_default())
        }
        AcceptChannelField::ChannelType => {
            Variable::Features(ac.tlvs.channel_type.clone().unwrap_or_default())
        }
    }
}

/// Extracts a field from a decoded invoice.
fn extract_invoice_field(invoice: &Invoice, field: InvoiceField) -> Variable {
    match field {
        InvoiceField::PaymentHash => Variable::PaymentField(invoice.payment_hash),
        InvoiceField::PaymentSecret => Variable::PaymentField(invoice.payment_secret),
    }
}

/// Extracts a field from a parsed `accept_channel2` message.
fn extract_accept_channel2_field(ac: &AcceptChannel2, field: AcceptChannel2Field) -> Variable {
    match field {
        AcceptChannel2Field::TemporaryChannelId => Variable::ChannelId(ac.temporary_channel_id),
        AcceptChannel2Field::FundingSatoshis => Variable::Amount(ac.funding_satoshis),
        AcceptChannel2Field::DustLimitSatoshis => Variable::Amount(ac.dust_limit_satoshis),
        AcceptChannel2Field::MaxHtlcValueInFlightMsat => {
            Variable::Amount(ac.max_htlc_value_in_flight_msat)
        }
        AcceptChannel2Field::HtlcMinimumMsat => Variable::Amount(ac.htlc_minimum_msat),
        AcceptChannel2Field::MinimumDepth => Variable::BlockHeight(ac.minimum_depth),
        AcceptChannel2Field::ToSelfDelay => Variable::U16(ac.to_self_delay),
        AcceptChannel2Field::MaxAcceptedHtlcs => Variable::U16(ac.max_accepted_htlcs),
        AcceptChannel2Field::FundingPubkey => Variable::Point(ac.funding_pubkey),
        AcceptChannel2Field::RevocationBasepoint => Variable::Point(ac.revocation_basepoint),
        AcceptChannel2Field::PaymentBasepoint => Variable::Point(ac.payment_basepoint),
        AcceptChannel2Field::DelayedPaymentBasepoint => {
            Variable::Point(ac.delayed_payment_basepoint)
        }
        AcceptChannel2Field::HtlcBasepoint => Variable::Point(ac.htlc_basepoint),
        AcceptChannel2Field::FirstPerCommitmentPoint => {
            Variable::Point(ac.first_per_commitment_point)
        }
        AcceptChannel2Field::SecondPerCommitmentPoint => {
            Variable::Point(ac.second_per_commitment_point)
        }
        AcceptChannel2Field::UpfrontShutdownScript => {
            Variable::Bytes(ac.tlvs.upfront_shutdown_script.clone().unwrap_or_default())
        }
        AcceptChannel2Field::ChannelType => {
            Variable::Features(ac.tlvs.channel_type.clone().unwrap_or_default())
        }
    }
}

/// Returns `None` for empty slices, `Some(vec)` otherwise.
fn nonempty_or_none(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() {
        None
    } else {
        Some(bytes.to_vec())
    }
}

#[cfg(test)]
mod tests;
