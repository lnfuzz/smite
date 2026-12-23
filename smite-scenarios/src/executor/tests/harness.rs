//! Mocks and fixtures shared by the executor tests.

use crate::executor::*;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::ecdh::SharedSecret;
use bitcoin::{Amount, Transaction};
use smite::bolt::{
    AcceptChannelTlvs, ChannelTypeVariant, FromMessage, REGTEST_CHAIN_HASH, UpdateFailHtlcTlvs,
    UpdateFulfillHtlcTlvs,
};
use smite::channel_tx::ChannelCommitments;
use smite::onion::{OnionPacket, Peeled, peel};
use std::collections::VecDeque;
use std::str::FromStr;

// -- MockConnection --

struct MockConnection {
    recv_queue: VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}

impl MockConnection {
    fn new() -> Self {
        Self {
            recv_queue: VecDeque::new(),
            sent: Vec::new(),
        }
    }
}

impl Connection for MockConnection {
    fn send_message(&mut self, msg: &[u8]) -> Result<(), ConnectionError> {
        self.sent.push(msg.to_vec());
        Ok(())
    }

    fn recv_message(&mut self) -> Result<Vec<u8>, ConnectionError> {
        self.recv_queue
            .pop_front()
            .ok_or_else(|| ConnectionError::Io(std::io::ErrorKind::UnexpectedEof.into()))
    }

    fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> Result<(), ConnectionError> {
        Ok(())
    }

    fn read_timeout(&self) -> Result<Option<Duration>, ConnectionError> {
        Ok(None)
    }
}

// Mocking BitcoinCli via MockBitcoinCli

/// The block position [`MockBitcoinCli`] reports for the first transaction
/// broadcast and confirmed. Each later broadcast gets the next `tx_index`.
/// Distinctive, so tests can verify the executor combined it with the funding
/// transaction's vout.
const MOCK_BLOCK_HEIGHT: u32 = 800_042;
const MOCK_TX_INDEX: u32 = 7;

/// The real `short_channel_id` of the funding flow's first broadcast and
/// confirmed channel: the mock's block position and the funding output's vout
/// 0.
pub const FUNDING_SCID: ShortChannelId = ShortChannelId::new(MOCK_BLOCK_HEIGHT, MOCK_TX_INDEX, 0);

/// The real `short_channel_id` of the second broadcast and confirmed channel:
/// the mock's next block position and the funding output's vout 0.
pub const SECOND_FUNDING_SCID: ShortChannelId =
    ShortChannelId::new(MOCK_BLOCK_HEIGHT, MOCK_TX_INDEX + 1, 0);

#[derive(Default)]
pub struct MockBitcoinCli {
    pub mine_blocks_calls: Vec<u8>,
    pub mined_private_mempool: Vec<String>,
    pub broadcast_calls: Vec<Transaction>,
    pub block_position_lookups: Vec<Txid>,
    utxos: Vec<Utxo>,
    change_spk: ScriptBuf,
    confirmations: u32,
}

impl BitcoinRpc for MockBitcoinCli {
    fn mine_blocks(&mut self, num_blocks: u8, private_mempool: &[String]) {
        self.mine_blocks_calls.push(num_blocks);
        self.mined_private_mempool = private_mempool.to_vec();
        self.confirmations += u32::from(num_blocks);
    }

    fn get_utxos(&mut self) -> Vec<Utxo> {
        self.utxos.clone()
    }

    fn get_new_address_script_pubkey(&mut self) -> ScriptBuf {
        self.change_spk.clone()
    }

    fn sign_and_broadcast_tx(&mut self, tx: &bitcoin::Transaction) -> Option<String> {
        self.broadcast_calls.push(tx.clone());

        // Simulate a mempool-policy rejection: if any output is below its
        // dust threshold, return the tx hex so it gets queued in the
        // private mempool. Otherwise the tx is accepted.
        let has_dust = tx
            .output
            .iter()
            .any(|o| o.value < o.script_pubkey.minimal_non_dust());
        if has_dust {
            Some(bitcoin::consensus::encode::serialize_hex(tx))
        } else {
            None
        }
    }

    fn lock_utxos(&mut self, outpoints: &[OutPoint]) {
        self.utxos.retain(|u| !outpoints.contains(&u.outpoint));
    }

    fn get_transaction_confirmations(&mut self, _txid: Txid) -> u32 {
        self.confirmations
    }

    fn get_transaction_block_position(&mut self, txid: Txid) -> Option<TxBlockPosition> {
        self.block_position_lookups.push(txid);
        if self.confirmations == 0 {
            return None;
        }
        // Each broadcast transaction gets its own index, so no two channels
        // share a real SCID.
        let index = self
            .broadcast_calls
            .iter()
            .position(|tx| tx.compute_txid() == txid)?;
        Some(TxBlockPosition {
            block_height: MOCK_BLOCK_HEIGHT,
            tx_index: MOCK_TX_INDEX + u32::try_from(index).expect("broadcast count fits in u32"),
        })
    }
}

// Mocking TargetRpc via MockTargetRpc

/// The any-amount regtest invoice [`MockTargetRpc`] creates.
pub const SAMPLE_INVOICE: &str = "lnbcrt1p4sxgp6dqqpp5stgpvzv5nhf33wugs0nk06ft20a4zw7h8lddr4jzgs8rmgjkfmeqsp5pqa7cfdsru444xk2w2qq0c5swd0geqs50vj9lkuslsdrmx3a592s9qrsgqcqpjmm69pcemajx03wllsxtqu26cqeny63h6ehsn4gteaey54qg203jhge0w0klmyl99slhpf496aqv4apsxl9msuth2u75ax2hlxut7ceqpjj2upg";

/// The payment hash of [`SAMPLE_INVOICE`].
pub fn sample_invoice_payment_hash() -> [u8; 32] {
    hex::decode("82d01609949dd318bb8883e767e92b53fb513bd73fdad1d642440e3da2564ef2")
        .expect("valid payment hash hex")
        .try_into()
        .expect("32-byte payment hash")
}

/// The payment secret of [`SAMPLE_INVOICE`].
pub fn sample_invoice_payment_secret() -> [u8; 32] {
    hex::decode("083bec25b01f2b5a9aca728007e290735e8c82147b245fdb90fc1a3d9a3da155")
        .expect("valid payment secret hex")
        .try_into()
        .expect("32-byte payment secret")
}

#[derive(Default)]
pub struct MockTargetRpc {
    pub chain_syncs: usize,
    /// Invoice `create_invoice` returns instead of [`SAMPLE_INVOICE`].
    invoice: Option<&'static str>,
    /// Whether `create_invoice` times out.
    rpc_timeout: bool,
}

impl TargetRpc for MockTargetRpc {
    fn chain_sync(&mut self) {
        self.chain_syncs += 1;
    }

    fn create_invoice(&mut self) -> Result<String, smite::rpc::RpcError> {
        if self.rpc_timeout {
            // A socket read timeout surfaces as `WouldBlock`.
            return Err(smite::rpc::RpcError::new(
                "invoice",
                std::io::ErrorKind::WouldBlock.into(),
            ));
        }
        Ok(self.invoice.unwrap_or(SAMPLE_INVOICE).to_owned())
    }
}

// -- Fixture --

/// An [`Executor`] wired to a mock peer and a mock bitcoind.
pub struct Fixture {
    executor: Executor<MockConnection, MockBitcoinCli, MockTargetRpc>,
}

impl Fixture {
    /// A fixture with a silent peer and a wallet holding [`sample_utxo`].
    pub fn new() -> Self {
        let bitcoin_cli = MockBitcoinCli {
            utxos: vec![sample_utxo()],
            change_spk: sample_change_spk(),
            ..Default::default()
        };
        Self {
            executor: Executor::new(
                MockConnection::new(),
                bitcoin_cli,
                MockTargetRpc::default(),
                sample_context(),
            ),
        }
    }

    /// Funds the wallet with `utxos` instead of the default [`sample_utxo`].
    pub fn with_utxos(mut self, utxos: Vec<Utxo>) -> Self {
        self.executor.bitcoin_cli.utxos = utxos;
        self
    }

    /// Makes the target create `bolt11` instead of the default
    /// [`SAMPLE_INVOICE`].
    pub fn with_invoice(mut self, bolt11: &'static str) -> Self {
        self.executor.rpc.invoice = Some(bolt11);
        self
    }

    /// Makes `create_invoice` time out.
    pub fn with_rpc_timeout(mut self) -> Self {
        self.executor.rpc.rpc_timeout = true;
        self
    }

    /// Queues `msg` as the peer's next reply.
    pub fn queue(mut self, msg: &Message) -> Self {
        self.executor.conn.recv_queue.push_back(msg.encode());
        self
    }

    /// Returns the number of queued peer replies the executor has not read.
    pub fn queued_len(&self) -> usize {
        self.executor.conn.recv_queue.len()
    }

    /// Runs `program` against the target, panicking if execution fails.
    pub fn run(&mut self, program: &Program) {
        self.executor
            .execute(program, std::time::Instant::now())
            .expect("program execution successful");
    }

    /// Runs `program` against the target, returning the error it fails with.
    pub fn run_err(&mut self, program: &Program) -> ExecuteError {
        self.executor
            .execute(program, std::time::Instant::now())
            .expect_err("program execution failure")
    }

    /// Returns the negotiation recorded for `id`.
    pub fn negotiation(&self, id: &TemporaryChannelId) -> &PendingChannel {
        self.executor
            .negotiations
            .get(id)
            .expect("negotiation recorded")
    }

    /// Returns the channel state recorded for `id`.
    pub fn channel_state(&self, id: &ChannelId) -> &ChannelState {
        self.executor
            .channel_states
            .get(id)
            .expect("channel state recorded")
    }

    /// Returns every channel state the executor recorded.
    pub fn channel_states(&self) -> &HashMap<ChannelId, ChannelState> {
        &self.executor.channel_states
    }

    /// Returns the mock bitcoind the executor drives.
    pub fn bitcoin(&self) -> &MockBitcoinCli {
        &self.executor.bitcoin_cli
    }

    /// Returns the mock RPC interface to the target.
    pub fn rpc(&self) -> &MockTargetRpc {
        &self.executor.rpc
    }

    /// Returns the transactions held outside Bitcoin Core's mempool.
    pub fn private_mempool(&self) -> &[(Txid, String)] {
        &self.executor.private_mempool
    }

    /// Returns the number of messages the executor sent.
    pub fn sent_len(&self) -> usize {
        self.executor.conn.sent.len()
    }

    /// Decodes the `n`th message the executor sent, panicking if it is not an
    /// `M`.
    pub fn sent<M: FromMessage>(&self, n: usize) -> M {
        let bytes = self.executor.conn.sent.get(n).unwrap_or_else(|| {
            panic!(
                "expected at least {} sent messages, got {}",
                n + 1,
                self.sent_len()
            )
        });
        let msg = Message::decode(bytes).expect("valid message");
        let got = msg.to_string();
        M::from_message(msg).unwrap_or_else(|| panic!("expected {}, got {got}", M::TYPE))
    }
}

// -- Helpers --

/// The `temporary_channel_id` of the sample negotiation.
pub const TEMPORARY_CHANNEL_ID: TemporaryChannelId = TemporaryChannelId::new([0xbb; 32]);

/// The `temporary_channel_id` of a second negotiation, for tests that run two.
pub const SECOND_TEMPORARY_CHANNEL_ID: TemporaryChannelId = TemporaryChannelId::new([0xcc; 32]);

pub fn sample_secret_key(byte: u8) -> SecretKey {
    let mut key_bytes = [0u8; 32];
    key_bytes[31] = byte;
    SecretKey::from_slice(&key_bytes).expect("valid secret key")
}

pub fn sample_pubkey(byte: u8) -> PublicKey {
    PublicKey::from_secret_key(&Secp256k1::new(), &sample_secret_key(byte))
}

pub fn sample_context() -> ProgramContext {
    ProgramContext {
        target_pubkey: sample_pubkey(1),
        chain_hash: REGTEST_CHAIN_HASH,
        block_height: 800_000,
        negotiated_features: Features::from_bits(&[
            Features::OPTION_STATIC_REMOTEKEY,
            Features::OPTION_ANCHORS,
        ]),
        local_node_secret: SecretKey::from_slice(&[0xee; 32]).unwrap(),
    }
}

pub fn sample_utxo() -> Utxo {
    Utxo {
        amount: Amount::from_sat(10_008_942),
        outpoint: OutPoint {
            txid: "a1f7b953dc8c3db0222d931d3e2613f9971af75a09a005b31af057f8414cc5d7"
                .parse()
                .expect("valid txid"),
            vout: 0,
        },
        script_pubkey: ScriptBuf::from(
            hex::decode("0014a10d9257489e685dda030662390dc177852faf13")
                .expect("valid P2WPKH scriptpubkey hex"),
        ),
    }
}

fn sample_change_spk() -> ScriptBuf {
    ScriptBuf::from(
        hex::decode("00142e532c12351a5c81e23c8a76d19345ca7b6de57a")
            .expect("valid P2WPKH scriptpubkey hex"),
    )
}

pub fn sample_accept_channel() -> AcceptChannel {
    AcceptChannel {
        temporary_channel_id: TEMPORARY_CHANNEL_ID,
        dust_limit_satoshis: 546,
        max_htlc_value_in_flight_msat: 100_000_000,
        channel_reserve_satoshis: 10_000,
        htlc_minimum_msat: 1_000,
        minimum_depth: 6,
        to_self_delay: 144,
        max_accepted_htlcs: 483,
        funding_pubkey: sample_pubkey(1),
        revocation_basepoint: sample_pubkey(2),
        payment_basepoint: sample_pubkey(3),
        delayed_payment_basepoint: sample_pubkey(4),
        htlc_basepoint: sample_pubkey(5),
        first_per_commitment_point: sample_pubkey(6),
        tlvs: AcceptChannelTlvs {
            upfront_shutdown_script: Some(vec![0xde, 0xad]),
            channel_type: Some(vec![0x40, 0x10, 0x00]),
        },
    }
}

// -- Sample open_channel --

/// How a program produces the six pubkeys of an `open_channel`.
///
/// The IR cannot load a literal point, so program builders need a `PointSource`
/// to derive them.
#[derive(Clone, Copy)]
pub enum PointSource {
    /// The target's pubkey, read from the program context.
    TargetContext,
    /// A pubkey derived from this private key.
    Secret([u8; 32]),
}

impl PointSource {
    /// The pubkey a program built from this source should derive.
    pub fn pubkey(self) -> PublicKey {
        match self {
            Self::TargetContext => sample_context().target_pubkey,
            Self::Secret(bytes) => {
                let sk = SecretKey::from_slice(&bytes).expect("valid private key");
                PublicKey::from_secret_key(&Secp256k1::new(), &sk)
            }
        }
    }
}

/// An `open_channel` a test sends, paired with the source of its pubkeys.
///
/// `message` is exactly what the executor must put on the wire, so tests can
/// compare it to what the executor actually sent.
pub struct SampleOpenChannel {
    /// What the executor must send.
    pub message: OpenChannel,
    /// How the program produces the six pubkeys of `message`.
    pub points: PointSource,
}

impl SampleOpenChannel {
    /// A sample `open_channel` whose pubkeys come from `points`.
    pub fn new(points: PointSource) -> Self {
        let pubkey = points.pubkey();
        Self {
            message: OpenChannel {
                chain_hash: sample_context().chain_hash,
                temporary_channel_id: TEMPORARY_CHANNEL_ID,
                funding_satoshis: 100_000,
                push_msat: 0,
                dust_limit_satoshis: 546,
                max_htlc_value_in_flight_msat: 100_000_000,
                channel_reserve_satoshis: 10_000,
                htlc_minimum_msat: 1_000,
                feerate_per_kw: 253,
                to_self_delay: 144,
                max_accepted_htlcs: 483,
                funding_pubkey: pubkey,
                revocation_basepoint: pubkey,
                payment_basepoint: pubkey,
                delayed_payment_basepoint: pubkey,
                htlc_basepoint: pubkey,
                first_per_commitment_point: pubkey,
                channel_flags: 1,
                tlvs: OpenChannelTlvs {
                    upfront_shutdown_script: Some(vec![]),
                    channel_type: Some(ChannelTypeVariant::Anchors.encode()),
                },
            },
            points,
        }
    }
}

/// The `open_channel` the message-building tests send: an announced channel
/// carrying the target's pubkey in every pubkey field.
pub fn announced_open_channel() -> SampleOpenChannel {
    SampleOpenChannel::new(PointSource::TargetContext)
}

// -- Sample update_add_htlc --

/// An `update_add_htlc` a test sends, plus the onion inputs the program loads
/// to build its `onion_routing_packet` for the target.
///
/// `channel_id` and `onion_routing_packet` are not part of the sample because
/// the program derives them, so tests supply them to [`Self::message`].
pub struct SampleUpdateAddHtlc {
    pub id: u64,
    pub amount_msat: u64,
    pub payment_hash: [u8; 32],
    pub cltv_expiry: u32,
    /// The session key of the onion routing packet.
    pub session_key: [u8; 32],
    /// The payment secret in the target's final-hop payload.
    pub payment_secret: [u8; 32],
}

impl SampleUpdateAddHtlc {
    /// The message the executor must send on `channel_id` with
    /// `onion_routing_packet`.
    pub fn message(
        &self,
        channel_id: ChannelId,
        onion_routing_packet: &[u8; PAYMENT_ONION_PACKET_SIZE],
    ) -> UpdateAddHtlc {
        UpdateAddHtlc {
            channel_id,
            id: self.id,
            amount_msat: self.amount_msat,
            payment_hash: self.payment_hash,
            cltv_expiry: self.cltv_expiry,
            onion_routing_packet: *onion_routing_packet,
            tlvs: UpdateAddHtlcTlvs::default(),
        }
    }

    /// The HTLC this message adds, offered by the channel opener.
    pub fn htlc(&self) -> Htlc {
        Htlc {
            id: self.id,
            offerer: Side::Opener,
            amount_msat: self.amount_msat,
            cltv_expiry: self.cltv_expiry,
            payment_hash: self.payment_hash,
        }
    }

    /// The payload the target must find as the final hop of the onion.
    pub fn final_hop_payload(&self) -> HopPayload {
        HopPayload::receive(
            self.amount_msat,
            self.cltv_expiry,
            self.payment_secret,
            self.amount_msat,
        )
    }
}

/// Peels the onion of `add` as the target, which must be the final hop.
/// Returns the decoded payload and the shared secret the target derives.
pub fn peel_as_target(add: &UpdateAddHtlc) -> (HopPayload, SharedSecret) {
    let target_key = sample_secret_key(1);
    let packet = OnionPacket::decode(&add.onion_routing_packet).expect("valid onion packet");
    let Peeled::Final {
        payload,
        shared_secret,
    } = peel(&packet, &target_key, &add.payment_hash, None).expect("target peels")
    else {
        panic!("target should be the final hop");
    };
    (
        HopPayload::decode(&payload).expect("valid hop payload"),
        shared_secret,
    )
}

/// The preimage of [`sample_update_add_htlc`]'s `payment_hash`.
const SAMPLE_PAYMENT_PREIMAGE: [u8; 32] = [0x44; 32];

/// The `update_add_htlc` the HTLC tests send: the first HTLC of the channel,
/// paying [`SAMPLE_PAYMENT_PREIMAGE`]'s hash and expiring 144 blocks after the
/// context's block height.
pub fn sample_update_add_htlc() -> SampleUpdateAddHtlc {
    SampleUpdateAddHtlc {
        id: 0,
        amount_msat: 50_000_000,
        payment_hash: sha256::Hash::hash(&SAMPLE_PAYMENT_PREIMAGE).to_byte_array(),
        cltv_expiry: sample_context().block_height + 144,
        session_key: [0x33; 32],
        payment_secret: [0x22; 32],
    }
}

/// A [`sample_update_add_htlc`] whose amount is below the target's dust limit,
/// so it is trimmed from the target's commitment regardless of the HTLC
/// transaction fee.
pub fn dust_update_add_htlc() -> SampleUpdateAddHtlc {
    SampleUpdateAddHtlc {
        amount_msat: (funded_accept_channel().dust_limit_satoshis - 1) * 1000,
        ..sample_update_add_htlc()
    }
}

// -- Funding fixture --
//
// The funding keys are chosen from BOLT 3 test vectors. All other constants are
// derived from these keys.

/// The opener's funding key for the funding flow.
pub fn opener_funding_sk() -> SecretKey {
    SecretKey::from_str("30ff4956bbdd3222d44cc5e8a1261dab1e07957bdac5ae88fe3261ef321f3749")
        .expect("valid secret key")
}

/// The acceptor's funding key for the funding flow.
pub fn acceptor_funding_sk() -> SecretKey {
    SecretKey::from_str("1552dfba4f6cf29a62a0af13c8d6981d36d0ef8d61ba10fb0fe90da7634d7e13")
        .expect("valid secret key")
}

/// The outpoint of the funding transaction the funding-flow programs build.
pub fn funding_outpoint() -> OutPoint {
    OutPoint {
        txid: "09b0549b35f14ee862f63bd75811c6c27963c4dea6766ec6836952ec78df1e7e"
            .parse()
            .expect("valid txid"),
        vout: 0,
    }
}

/// The channel id the funding flow's transaction produces.
pub fn funding_channel_id() -> ChannelId {
    ChannelId::v1_from_funding_outpoint(funding_outpoint())
}

/// The acceptor's `funding_signed` for the channel `open_channel` and
/// `accept_channel` negotiate at `funding_outpoint`, signed with
/// [`acceptor_funding_sk`].
pub fn funding_signed_for(
    open_channel: &OpenChannel,
    accept_channel: &AcceptChannel,
    funding_outpoint: OutPoint,
) -> FundingSigned {
    let (config, commitments) =
        ChannelConfig::from_negotiation(open_channel, accept_channel, funding_outpoint)
            .expect("valid initial commitments");

    let acceptor = HolderIdentity {
        side: Side::Acceptor,
        funding_privkey: acceptor_funding_sk(),
        htlc_basepoint_privkey: acceptor_funding_sk(),
    };

    FundingSigned {
        channel_id: ChannelId::v1_from_funding_outpoint(funding_outpoint),
        signature: config
            .sign_counterparty_commitment(&commitments, &acceptor)
            .0,
    }
}

/// The acceptor's `funding_signed` for the funding flow's channel.
pub fn funding_signed_reply() -> Message {
    Message::FundingSigned(funding_signed_for(
        &funded_open_channel().message,
        &funded_accept_channel(),
        funding_outpoint(),
    ))
}

/// The target's `channel_ready` for the funding flow's channel.
pub fn channel_ready_reply(second_per_commitment_point: PublicKey) -> Message {
    Message::ChannelReady(ChannelReady {
        channel_id: funding_channel_id(),
        second_per_commitment_point,
        tlvs: ChannelReadyTlvs::default(),
    })
}

/// The target's `revoke_and_ack` for the funding flow's channel, revealing
/// `per_commitment_secret` of the commitment it revokes.
pub fn revoke_and_ack_reply(
    per_commitment_secret: SecretKey,
    next_per_commitment_point: PublicKey,
) -> Message {
    Message::RevokeAndAck(RevokeAndAck {
        channel_id: funding_channel_id(),
        per_commitment_secret: per_commitment_secret.secret_bytes(),
        next_per_commitment_point,
    })
}

/// The target's `commitment_signed` for the funding flow's channel, signing
/// with [`acceptor_funding_sk`] the holder's commitment as `update` moves it on
/// from its initial state.
fn commitment_signed_reply(update: impl FnOnce(&mut ChannelCommitments)) -> Message {
    let (config, mut commitments) = ChannelConfig::from_negotiation(
        &funded_open_channel().message,
        &funded_accept_channel(),
        funding_outpoint(),
    )
    .expect("valid initial commitments");
    update(&mut commitments);

    let acceptor = HolderIdentity {
        side: Side::Acceptor,
        funding_privkey: acceptor_funding_sk(),
        htlc_basepoint_privkey: acceptor_funding_sk(),
    };
    let (signature, htlc_signatures) = config.sign_counterparty_commitment(&commitments, &acceptor);

    Message::CommitmentSigned(CommitmentSigned {
        channel_id: funding_channel_id(),
        signature,
        htlc_signatures,
        tlvs: CommitmentSignedTlvs {
            funding_txid: Some(funding_outpoint().txid),
        },
    })
}

/// The target's `commitment_signed` adding [`sample_update_add_htlc`] to the
/// holder's commitment 1, on the point `send_channel_ready` reveals.
pub fn add_htlc_commitment_signed_reply() -> Message {
    commitment_signed_reply(|commitments| {
        commitments
            .add_htlc(Side::Opener, sample_update_add_htlc().htlc())
            .expect("HTLC within the opener's balance");
        commitments.advance_commitment_number(Side::Opener);
        commitments.update_per_commitment_point(Side::Opener, sample_pubkey(11));
    })
}

/// The target's `commitment_signed` fulfilling [`sample_update_add_htlc`] on
/// the holder's commitment 2.
pub fn fulfill_htlc_commitment_signed_reply() -> Message {
    commitment_signed_reply(|commitments| {
        let htlc = sample_update_add_htlc().htlc();
        commitments
            .add_htlc(Side::Opener, htlc)
            .expect("HTLC within the opener's balance");
        commitments
            .fulfill_htlc(Side::Opener, htlc.id, htlc.offerer)
            .expect("HTLC in flight");
        commitments.advance_commitment_number(Side::Opener);
        commitments.advance_commitment_number(Side::Opener);
        commitments.update_per_commitment_point(Side::Opener, sample_pubkey(12));
    })
}

/// The target's `update_fulfill_htlc` for the HTLC the holder offered on the
/// funding flow's channel, revealing [`SAMPLE_PAYMENT_PREIMAGE`].
pub fn update_fulfill_htlc_reply() -> Message {
    Message::UpdateFulfillHtlc(UpdateFulfillHtlc {
        channel_id: funding_channel_id(),
        id: sample_update_add_htlc().id,
        payment_preimage: SAMPLE_PAYMENT_PREIMAGE,
        tlvs: UpdateFulfillHtlcTlvs::default(),
    })
}

/// The target's `update_fail_htlc` for the HTLC the holder offered on the
/// funding flow's channel.
pub fn update_fail_htlc_reply() -> Message {
    Message::UpdateFailHtlc(UpdateFailHtlc {
        channel_id: funding_channel_id(),
        id: sample_update_add_htlc().id,
        reason: vec![0x55; 32],
        tlvs: UpdateFailHtlcTlvs::default(),
    })
}

/// The target's `update_fail_malformed_htlc` for the HTLC the holder offered on
/// the funding flow's channel.
pub fn update_fail_malformed_htlc_reply() -> Message {
    Message::UpdateFailMalformedHtlc(UpdateFailMalformedHtlc {
        channel_id: funding_channel_id(),
        id: sample_update_add_htlc().id,
        sha256_of_onion: sha256::Hash::from_byte_array([0x66; 32]),
        // BADONION | PERM | 5, `invalid_onion_hmac`.
        failure_code: 0xc005,
    })
}

/// A fixture with the target's `accept_channel` and `funding_signed` for the
/// funding flow queued.
pub fn recv_funding_signed_fixture() -> Fixture {
    Fixture::new()
        .queue(&Message::AcceptChannel(funded_accept_channel()))
        .queue(&funding_signed_reply())
}

/// A fixture with the target's `accept_channel` and `funding_signed` for
/// [`unpushed_open_channel`] queued.
pub fn recv_unpushed_funding_signed_fixture() -> Fixture {
    Fixture::new()
        .queue(&Message::AcceptChannel(funded_accept_channel()))
        .queue(&Message::FundingSigned(funding_signed_for(
            &unpushed_open_channel().message,
            &funded_accept_channel(),
            funding_outpoint(),
        )))
}

/// A [`recv_funding_signed_fixture`] with the target's `channel_ready` queued
/// too, plus the per-commitment point it carries for the assertions.
pub fn recv_channel_ready_fixture() -> (Fixture, PublicKey) {
    let target_pcp = sample_pubkey(7);
    let fx = recv_funding_signed_fixture().queue(&channel_ready_reply(target_pcp));

    (fx, target_pcp)
}

/// A [`recv_channel_ready_fixture`] with the target's `revoke_and_ack` and
/// `commitment_signed` responses to our `commitment_signed` adding
/// [`sample_update_add_htlc`].
pub fn recv_add_htlc_commitment_reply_fixture() -> Fixture {
    let (fx, _) = recv_channel_ready_fixture();
    fx.queue(&revoke_and_ack_reply(
        sample_secret_key(10),
        sample_pubkey(8),
    ))
    .queue(&add_htlc_commitment_signed_reply())
}

/// A [`recv_add_htlc_commitment_reply_fixture`] with the target's
/// `update_fulfill_htlc` for [`sample_update_add_htlc`] and the
/// `commitment_signed` committing it queued too.
pub fn recv_fulfill_htlc_fixture() -> Fixture {
    recv_add_htlc_commitment_reply_fixture()
        .queue(&update_fulfill_htlc_reply())
        .queue(&fulfill_htlc_commitment_signed_reply())
}

/// The `open_channel` of the funding flow, with all six pubkeys derived from
/// [`opener_funding_sk`].
pub fn funded_open_channel() -> SampleOpenChannel {
    let mut oc = SampleOpenChannel::new(PointSource::Secret(opener_funding_sk().secret_bytes()));
    oc.message.funding_satoshis = 10_000_000;
    oc.message.push_msat = 3_000_000_000;
    oc.message.feerate_per_kw = 15_000;
    oc.message.tlvs.channel_type = Some(ChannelTypeVariant::StaticRemoteKey.encode());

    oc
}

/// A [`funded_open_channel`] that pushes nothing, so the target's commitment
/// has no `to_local` output. It funds the same transaction, so the channel id
/// is unchanged.
pub fn unpushed_open_channel() -> SampleOpenChannel {
    let mut oc = funded_open_channel();
    oc.message.push_msat = 0;

    oc
}

/// The target's `accept_channel` for [`funded_open_channel`], with all five
/// static pubkeys derived from [`acceptor_funding_sk`].
pub fn funded_accept_channel() -> AcceptChannel {
    let acceptor_pk = PublicKey::from_secret_key(&Secp256k1::new(), &acceptor_funding_sk());

    AcceptChannel {
        temporary_channel_id: TEMPORARY_CHANNEL_ID,
        dust_limit_satoshis: 546,
        max_htlc_value_in_flight_msat: 100_000_000,
        channel_reserve_satoshis: 10_000,
        htlc_minimum_msat: 1_000,
        minimum_depth: 6,
        to_self_delay: 144,
        max_accepted_htlcs: 483,
        funding_pubkey: acceptor_pk,
        revocation_basepoint: acceptor_pk,
        payment_basepoint: acceptor_pk,
        delayed_payment_basepoint: acceptor_pk,
        htlc_basepoint: acceptor_pk,
        // Distinct from the static pubkeys and every other sample pubkey the
        // tests use, as required by `AcceptChannelOracle`.
        first_per_commitment_point: sample_pubkey(10),
        tlvs: AcceptChannelTlvs {
            upfront_shutdown_script: None,
            channel_type: Some(ChannelTypeVariant::StaticRemoteKey.encode()),
        },
    }
}

/// A [`funded_open_channel`] with a different `temporary_channel_id`, so that
/// it negotiates a second channel.
pub fn second_funded_open_channel() -> SampleOpenChannel {
    let mut oc = funded_open_channel();
    oc.message.temporary_channel_id = SECOND_TEMPORARY_CHANNEL_ID;
    oc
}

/// The target's `accept_channel` for [`second_funded_open_channel`].
pub fn second_funded_accept_channel() -> AcceptChannel {
    AcceptChannel {
        temporary_channel_id: SECOND_TEMPORARY_CHANNEL_ID,
        // `AcceptChannelOracle` rejects a per-commitment point reused from
        // another channel.
        first_per_commitment_point: sample_pubkey(12),
        ..funded_accept_channel()
    }
}

/// The outpoint of the second channel's funding transaction, funded from the
/// second UTXO of [`recv_two_funding_signed_fixture`].
pub fn second_funding_outpoint() -> OutPoint {
    OutPoint {
        txid: "4babf25e65e63224c937fb3b8a31a813d91936bf5c3c5cd7fd1e83986ddc90ee"
            .parse()
            .expect("valid txid"),
        vout: 0,
    }
}

/// The channel id the second channel's funding transaction produces.
pub fn second_funding_channel_id() -> ChannelId {
    ChannelId::v1_from_funding_outpoint(second_funding_outpoint())
}

/// The acceptor's `funding_signed` for [`second_funded_open_channel`].
pub fn second_funding_signed_reply() -> Message {
    Message::FundingSigned(funding_signed_for(
        &second_funded_open_channel().message,
        &second_funded_accept_channel(),
        second_funding_outpoint(),
    ))
}

/// A fixture with the target's `accept_channel` and `funding_signed` for both
/// [`funded_open_channel`] and [`second_funded_open_channel`] queued, and a
/// UTXO to fund each.
pub fn recv_two_funding_signed_fixture() -> Fixture {
    let mut second_utxo = sample_utxo();
    second_utxo.outpoint.vout = 1;

    Fixture::new()
        .with_utxos(vec![sample_utxo(), second_utxo])
        .queue(&Message::AcceptChannel(funded_accept_channel()))
        .queue(&Message::AcceptChannel(second_funded_accept_channel()))
        .queue(&funding_signed_reply())
        .queue(&second_funding_signed_reply())
}
