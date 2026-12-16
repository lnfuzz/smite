//! Program fragments used by executor tests.
//!
//! Each helper appends one fragment to a [`ProgramBuilder`] and returns the
//! variables it produced, so that callers compose fragments without tracking
//! instruction indices. `*_program` helpers build a whole program.
//!
//! `raw_program` is an exception and doesn't use [`ProgramBuilder`] since its
//! purpose is to create malformed program.

use super::harness::{
    OPEN_CHANNEL2_SECRETS, PointSource, SampleOpenChannel, SampleUpdateAddHtlc,
    TEMPORARY_CHANNEL_ID, acceptor_funding_sk, funded_open_channel, opener_funding_sk,
    second_funded_open_channel,
};
use crate::executor::*;
use smite_ir::Instruction;
use smite_ir::builder::ProgramBuilder;
use smite_ir::operation::ShutdownScriptVariant;

// -- open_channel --

/// The variables a `BuildOpenChannel` fragment produces, named so that callers
/// don't need to manually track instruction indices.
#[derive(Clone, Copy)]
pub struct OpenChannelVars {
    pub chain_hash: usize,
    pub temporary_channel_id: usize,
    pub funding_satoshis: usize,
    pub push_msat: usize,
    pub dust_limit_satoshis: usize,
    pub max_htlc_value_in_flight_msat: usize,
    pub channel_reserve_satoshis: usize,
    pub htlc_minimum_msat: usize,
    pub feerate_per_kw: usize,
    pub to_self_delay: usize,
    pub max_accepted_htlcs: usize,
    pub funding_pubkey: usize,
    pub revocation_basepoint: usize,
    pub payment_basepoint: usize,
    pub delayed_payment_basepoint: usize,
    pub htlc_basepoint: usize,
    pub first_per_commitment_point: usize,
    pub channel_flags: usize,
    pub upfront_shutdown_script: usize,
    pub channel_type: usize,
    /// The `BuildOpenChannel` result.
    pub built: usize,
}

impl OpenChannelVars {
    /// The `BuildOpenChannel` inputs in order.
    pub fn build_inputs(&self) -> [usize; 20] {
        [
            self.chain_hash,
            self.temporary_channel_id,
            self.funding_satoshis,
            self.push_msat,
            self.dust_limit_satoshis,
            self.max_htlc_value_in_flight_msat,
            self.channel_reserve_satoshis,
            self.htlc_minimum_msat,
            self.feerate_per_kw,
            self.to_self_delay,
            self.max_accepted_htlcs,
            self.funding_pubkey,
            self.revocation_basepoint,
            self.payment_basepoint,
            self.delayed_payment_basepoint,
            self.htlc_basepoint,
            self.first_per_commitment_point,
            self.channel_flags,
            self.upfront_shutdown_script,
            self.channel_type,
        ]
    }
}

/// Emits inputs needed to construct `oc.message`, then the `BuildOpenChannel`
/// consuming them.
///
/// Uses `oc.points` to derive all six pubkeys and loads the chain hash from the
/// program context, ignoring those corresponding fields in `oc.message`.
pub fn build_open_channel(b: &mut ProgramBuilder, oc: &SampleOpenChannel) -> OpenChannelVars {
    let msg = &oc.message;
    let pubkey = match oc.points {
        PointSource::TargetContext => b.append(Operation::LoadTargetPubkeyFromContext, &[]),
        PointSource::Secret(bytes) => {
            let sk = b.append(Operation::LoadPrivateKey(bytes), &[]);
            b.append(Operation::DerivePoint, &[sk])
        }
    };

    let mut vars = OpenChannelVars {
        chain_hash: b.append(Operation::LoadChainHashFromContext, &[]),
        temporary_channel_id: b.append(Operation::LoadChannelId(msg.temporary_channel_id.0), &[]),
        funding_satoshis: b.append(Operation::LoadAmount(msg.funding_satoshis), &[]),
        push_msat: b.append(Operation::LoadAmount(msg.push_msat), &[]),
        dust_limit_satoshis: b.append(Operation::LoadAmount(msg.dust_limit_satoshis), &[]),
        max_htlc_value_in_flight_msat: b.append(
            Operation::LoadAmount(msg.max_htlc_value_in_flight_msat),
            &[],
        ),
        channel_reserve_satoshis: b
            .append(Operation::LoadAmount(msg.channel_reserve_satoshis), &[]),
        htlc_minimum_msat: b.append(Operation::LoadAmount(msg.htlc_minimum_msat), &[]),
        feerate_per_kw: b.append(Operation::LoadFeeratePerKw(msg.feerate_per_kw), &[]),
        to_self_delay: b.append(Operation::LoadU16(msg.to_self_delay), &[]),
        max_accepted_htlcs: b.append(Operation::LoadU16(msg.max_accepted_htlcs), &[]),
        funding_pubkey: pubkey,
        revocation_basepoint: pubkey,
        payment_basepoint: pubkey,
        delayed_payment_basepoint: pubkey,
        htlc_basepoint: pubkey,
        first_per_commitment_point: pubkey,
        channel_flags: b.append(Operation::LoadU8(msg.channel_flags), &[]),
        upfront_shutdown_script: b.append(
            Operation::LoadBytes(msg.tlvs.upfront_shutdown_script.clone().unwrap_or_default()),
            &[],
        ),
        channel_type: b.append(
            Operation::LoadFeatures(msg.tlvs.channel_type.clone().unwrap_or_default()),
            &[],
        ),
        // Filled in as soon as the inputs it consumes exist.
        built: 0,
    };
    vars.built = b.append(Operation::BuildOpenChannel, &vars.build_inputs());

    vars
}

/// The variables a sent `open_channel` produces.
#[derive(Clone, Copy)]
pub struct SentOpenChannel {
    /// The inputs of the message and the message itself.
    pub vars: OpenChannelVars,
    /// The `SendOpenChannel` result, an affine variable a single
    /// `RecvAcceptChannel` may consume.
    pub sent: usize,
}

/// Emits `oc` and sends it.
pub fn send_open_channel(b: &mut ProgramBuilder, oc: &SampleOpenChannel) -> SentOpenChannel {
    let vars = build_open_channel(b, oc);
    let sent = b.append(Operation::SendOpenChannel, &[vars.built]);

    SentOpenChannel { vars, sent }
}

/// A program that builds and sends `oc`.
pub fn send_open_channel_program(oc: &SampleOpenChannel) -> Program {
    let mut b = ProgramBuilder::new();
    send_open_channel(&mut b, oc);

    b.build()
}

/// The variables a channel negotiation produces.
#[derive(Clone, Copy)]
pub struct NegotiatedChannel {
    pub open_channel: SentOpenChannel,
    /// The `RecvAcceptChannel` result.
    pub accept_channel: usize,
}

/// Emits `oc`, sends it, and receives the peer's `accept_channel`.
pub fn negotiate_channel(b: &mut ProgramBuilder, oc: &SampleOpenChannel) -> NegotiatedChannel {
    let open_channel = send_open_channel(b, oc);
    let accept_channel = b.append(Operation::RecvAcceptChannel, &[open_channel.sent]);

    NegotiatedChannel {
        open_channel,
        accept_channel,
    }
}

/// A program that negotiates `oc`.
pub fn negotiate_channel_program(oc: &SampleOpenChannel) -> Program {
    let mut b = ProgramBuilder::new();
    negotiate_channel(&mut b, oc);

    b.build()
}

// -- open_channel2 --

/// Emits the inputs of `oc`, then the `BuildOpenChannel2` consuming them,
/// returning its result.
///
/// Derives the pubkeys from [`OPEN_CHANNEL2_SECRETS`], the
/// `temporary_channel_id` from the revocation basepoint, and loads the chain
/// hash from the program context, ignoring those fields in `oc`.
pub fn build_open_channel2(b: &mut ProgramBuilder, oc: &OpenChannel2) -> usize {
    let [
        funding_pubkey,
        revocation_basepoint,
        payment_basepoint,
        delayed_payment_basepoint,
        htlc_basepoint,
        first_per_commitment_point,
        second_per_commitment_point,
    ] = OPEN_CHANNEL2_SECRETS.map(|sk| {
        let sk = b.append(Operation::LoadPrivateKey(sk), &[]);
        b.append(Operation::DerivePoint, &[sk])
    });

    let inputs = [
        b.append(Operation::LoadChainHashFromContext, &[]),
        b.append(
            Operation::DeriveTemporaryChannelIdV2,
            &[revocation_basepoint],
        ),
        b.append(Operation::LoadFeeratePerKw(oc.funding_feerate_perkw), &[]),
        b.append(
            Operation::LoadFeeratePerKw(oc.commitment_feerate_perkw),
            &[],
        ),
        b.append(Operation::LoadAmount(oc.funding_satoshis), &[]),
        b.append(Operation::LoadAmount(oc.dust_limit_satoshis), &[]),
        b.append(Operation::LoadAmount(oc.max_htlc_value_in_flight_msat), &[]),
        b.append(Operation::LoadAmount(oc.htlc_minimum_msat), &[]),
        b.append(Operation::LoadU16(oc.to_self_delay), &[]),
        b.append(Operation::LoadU16(oc.max_accepted_htlcs), &[]),
        b.append(Operation::LoadBlockHeight(oc.locktime), &[]),
        funding_pubkey,
        revocation_basepoint,
        payment_basepoint,
        delayed_payment_basepoint,
        htlc_basepoint,
        first_per_commitment_point,
        second_per_commitment_point,
        b.append(Operation::LoadU8(oc.channel_flags), &[]),
        b.append(
            Operation::LoadBytes(oc.tlvs.upfront_shutdown_script.clone().unwrap_or_default()),
            &[],
        ),
        b.append(
            Operation::LoadFeatures(oc.tlvs.channel_type.clone().unwrap_or_default()),
            &[],
        ),
    ];

    b.append(
        Operation::BuildOpenChannel2 {
            require_confirmed_inputs: oc.tlvs.require_confirmed_inputs,
        },
        &inputs,
    )
}

/// Emits `oc` and sends it, returning the `SendOpenChannel2` result: an affine
/// variable a single `RecvAcceptChannel2` may consume.
pub fn send_open_channel2(b: &mut ProgramBuilder, oc: &OpenChannel2) -> usize {
    let built = build_open_channel2(b, oc);
    b.append(Operation::SendOpenChannel2, &[built])
}

/// The variables a v2 channel negotiation produces.
#[derive(Clone, Copy)]
pub struct NegotiatedChannel2 {
    /// The `SendOpenChannel2` result.
    pub sent: usize,
    /// The `RecvAcceptChannel2` result.
    pub accept_channel2: usize,
}

/// Emits `oc`, sends it, and receives the peer's `accept_channel2`.
pub fn negotiate_channel2(b: &mut ProgramBuilder, oc: &OpenChannel2) -> NegotiatedChannel2 {
    let sent = send_open_channel2(b, oc);
    let accept_channel2 = b.append(Operation::RecvAcceptChannel2, &[sent]);

    NegotiatedChannel2 {
        sent,
        accept_channel2,
    }
}

/// A program that negotiates `oc`.
pub fn negotiate_channel2_program(oc: &OpenChannel2) -> Program {
    let mut b = ProgramBuilder::new();
    negotiate_channel2(&mut b, oc);

    b.build()
}

// -- Funding transaction --

/// The funding transaction feerate used by the funding-flow programs.
const FUNDING_FEERATE_PER_KW: u32 = 15_000;

/// The variables a funding transaction fragment produces.
#[derive(Clone, Copy)]
pub struct FundingTxVars {
    pub opener_privkey: usize,
    pub opener_pubkey: usize,
    pub acceptor_privkey: usize,
    pub acceptor_pubkey: usize,
    pub funding_satoshis: usize,
    pub feerate_per_kw: usize,
    /// The `CreateFundingTransaction` result.
    pub tx: usize,
}

/// Emits a `CreateFundingTransaction` for [`funded_open_channel`], at
/// [`FUNDING_FEERATE_PER_KW`].
pub fn create_funding_tx(b: &mut ProgramBuilder) -> FundingTxVars {
    let funding_satoshis = funded_open_channel().message.funding_satoshis;
    create_funding_tx_with(b, funding_satoshis, FUNDING_FEERATE_PER_KW)
}

/// Emits a `CreateFundingTransaction` between the opener and acceptor funding
/// keys.
pub fn create_funding_tx_with(
    b: &mut ProgramBuilder,
    funding_satoshis: u64,
    feerate_per_kw: u32,
) -> FundingTxVars {
    let opener_privkey = b.append(
        Operation::LoadPrivateKey(opener_funding_sk().secret_bytes()),
        &[],
    );
    let opener_pubkey = b.append(Operation::DerivePoint, &[opener_privkey]);
    let acceptor_privkey = b.append(
        Operation::LoadPrivateKey(acceptor_funding_sk().secret_bytes()),
        &[],
    );
    let acceptor_pubkey = b.append(Operation::DerivePoint, &[acceptor_privkey]);
    let funding_satoshis = b.append(Operation::LoadAmount(funding_satoshis), &[]);
    let feerate_per_kw = b.append(Operation::LoadFeeratePerKw(feerate_per_kw), &[]);
    let tx = b.append(
        Operation::CreateFundingTransaction,
        &[
            opener_pubkey,
            acceptor_pubkey,
            funding_satoshis,
            feerate_per_kw,
        ],
    );

    FundingTxVars {
        opener_privkey,
        opener_pubkey,
        acceptor_privkey,
        acceptor_pubkey,
        funding_satoshis,
        feerate_per_kw,
        tx,
    }
}

// -- funding_created --

/// The variables a sent `funding_created` produces.
#[derive(Clone, Copy)]
pub struct SentFundingCreated {
    pub tx: FundingTxVars,
    pub temporary_channel_id: usize,
    /// The `SendFundingCreated` result, an affine variable a single
    /// `RecvFundingSigned` may consume.
    pub sent: usize,
}

/// Creates a funding transaction, broadcasts it, and sends `funding_created`
/// signed with the opener's funding key.
pub fn send_funding_created(b: &mut ProgramBuilder) -> SentFundingCreated {
    let tx = create_funding_tx(b);
    b.append(Operation::BroadcastTransaction, &[tx.tx]);

    send_funding_created_with(b, tx, tx.opener_privkey)
}

/// Sends `funding_created` for `tx`, signed with the `PrivateKey` variable
/// `signing_privkey`.
///
/// The `temporary_channel_id` is [`TEMPORARY_CHANNEL_ID`], the one
/// `announced_open_channel` and `funded_open_channel` use, so that the executor
/// finds the negotiation whose commitment it must sign.
pub fn send_funding_created_with(
    b: &mut ProgramBuilder,
    tx: FundingTxVars,
    signing_privkey: usize,
) -> SentFundingCreated {
    let temporary_channel_id = b.append(Operation::LoadChannelId(TEMPORARY_CHANNEL_ID.0), &[]);
    let sent = b.append(
        Operation::SendFundingCreated,
        &[
            tx.tx,
            signing_privkey,
            tx.opener_privkey,
            temporary_channel_id,
        ],
    );

    SentFundingCreated {
        tx,
        temporary_channel_id,
        sent,
    }
}

/// A program that sends `funding_created` without awaiting `funding_signed`.
pub fn send_funding_created_program() -> Program {
    let mut b = ProgramBuilder::new();
    send_funding_created(&mut b);

    b.build()
}

/// The variables a funded channel produces.
#[derive(Clone, Copy)]
pub struct FundedChannel {
    pub negotiated: NegotiatedChannel,
    pub funding_created: SentFundingCreated,
    /// The funded channel's ID from `RecvFundingSigned`.
    pub channel_id: usize,
}

/// Negotiates [`funded_open_channel`], sends `funding_created` and receives the
/// peer's `funding_signed`.
pub fn fund_channel(b: &mut ProgramBuilder) -> FundedChannel {
    let negotiated = negotiate_channel(b, &funded_open_channel());
    let funding_created = send_funding_created(b);
    let channel_id = b.append(Operation::RecvFundingSigned, &[funding_created.sent]);

    FundedChannel {
        negotiated,
        funding_created,
        channel_id,
    }
}

/// A program that funds a channel.
pub fn fund_channel_program() -> Program {
    let mut b = ProgramBuilder::new();
    fund_channel(&mut b);

    b.build()
}

/// Funds a channel, mines `confirmations` blocks, and receives the target's
/// `channel_ready`.
pub fn establish_channel(b: &mut ProgramBuilder, confirmations: u8) -> FundedChannel {
    let funded = fund_channel(b);
    b.append(Operation::MineBlocks(confirmations), &[]);
    b.append(Operation::RecvChannelReady, &[]);

    funded
}

/// A program that runs [`establish_channel`].
pub fn recv_channel_ready_program(confirmations: u8) -> Program {
    let mut b = ProgramBuilder::new();
    establish_channel(&mut b, confirmations);

    b.build()
}

/// Sends a `channel_ready` without an alias on the `ChannelId` variable
/// `channel_id`.
pub fn send_channel_ready(b: &mut ProgramBuilder, channel_id: usize) {
    let privkey = b.append(Operation::LoadPrivateKey([0x07; 32]), &[]);
    let point = b.append(Operation::DerivePoint, &[privkey]);
    let alias = b.append(Operation::LoadShortChannelId(0), &[]);
    b.append(
        Operation::SendChannelReady {
            include_alias: false,
        },
        &[channel_id, point, alias],
    );
}

// -- shutdown --

/// Sends a `shutdown` carrying `script` on the `ChannelId` variable
/// `channel_id`.
pub fn send_shutdown(b: &mut ProgramBuilder, channel_id: usize, script: ShutdownScriptVariant) {
    let scriptpubkey = b.append(Operation::LoadShutdownScript(script), &[]);
    b.append(Operation::SendShutdown, &[channel_id, scriptpubkey]);
}

/// A program that establishes the funding flow's channel, sends our
/// `channel_ready` and a `shutdown` for `channel_id` carrying `script`, and
/// receives the target's `shutdown`.
pub fn recv_shutdown_program(channel_id: ChannelId, script: ShutdownScriptVariant) -> Program {
    let mut b = ProgramBuilder::new();
    let funded = establish_channel(&mut b, 6);
    send_channel_ready(&mut b, funded.channel_id);
    let channel_id_var = b.append(Operation::LoadChannelId(channel_id.0), &[]);
    send_shutdown(&mut b, channel_id_var, script);
    b.append(Operation::RecvShutdown, &[]);

    b.build()
}

/// Negotiates [`funded_open_channel`] and [`second_funded_open_channel`], funds
/// both, mines to their `minimum_depth`, and receives a `channel_ready` for each.
/// Returns both channels, in that order.
pub fn establish_two_channels(b: &mut ProgramBuilder) -> (FundedChannel, FundedChannel) {
    let second = second_funded_open_channel();

    let first_negotiated = negotiate_channel(b, &funded_open_channel());
    let second_negotiated = negotiate_channel(b, &second);
    let first_funding_created = send_funding_created(b);
    let first_channel_id = b.append(Operation::RecvFundingSigned, &[first_funding_created.sent]);
    let tx = create_funding_tx_with(b, second.message.funding_satoshis, FUNDING_FEERATE_PER_KW);
    b.append(Operation::BroadcastTransaction, &[tx.tx]);
    let temporary_channel_id = b.append(
        Operation::LoadChannelId(second.message.temporary_channel_id.0),
        &[],
    );
    let second_funding_created = b.append(
        Operation::SendFundingCreated,
        &[
            tx.tx,
            tx.opener_privkey,
            tx.opener_privkey,
            temporary_channel_id,
        ],
    );
    let second_channel_id = b.append(Operation::RecvFundingSigned, &[second_funding_created]);
    b.append(Operation::MineBlocks(6), &[]);
    b.append(Operation::RecvChannelReady, &[]);
    b.append(Operation::RecvChannelReady, &[]);

    (
        FundedChannel {
            negotiated: first_negotiated,
            funding_created: first_funding_created,
            channel_id: first_channel_id,
        },
        FundedChannel {
            negotiated: second_negotiated,
            funding_created: SentFundingCreated {
                tx,
                temporary_channel_id,
                sent: second_funding_created,
            },
            channel_id: second_channel_id,
        },
    )
}

/// A program that runs [`establish_two_channels`].
pub fn recv_two_channel_ready_program() -> Program {
    let mut b = ProgramBuilder::new();
    establish_two_channels(&mut b);

    b.build()
}

// -- update_add_htlc --

/// Sends `update_add_htlc` on the `ChannelId` variable `channel_id`, with the
/// HTLC fields of `add` and an onion that pays the target directly.
pub fn send_update_add_htlc(b: &mut ProgramBuilder, channel_id: usize, add: &SampleUpdateAddHtlc) {
    let payment_hash = b.append(Operation::LoadPaymentField(add.payment_hash), &[]);
    let payment_secret = b.append(Operation::LoadPaymentField(add.payment_secret), &[]);
    send_update_add_htlc_with(b, channel_id, add, payment_hash, payment_secret);
}

/// Sends `update_add_htlc` on the `ChannelId` variable `channel_id`, with the
/// HTLC fields of `add` and the `PaymentField` variables `payment_hash` and
/// `payment_secret`.
pub fn send_update_add_htlc_with(
    b: &mut ProgramBuilder,
    channel_id: usize,
    add: &SampleUpdateAddHtlc,
    payment_hash: usize,
    payment_secret: usize,
) {
    let htlc_id = b.append(Operation::LoadHtlcId(add.id), &[]);
    let amount_msat = b.append(Operation::LoadAmount(add.amount_msat), &[]);
    let cltv_expiry = b.append(Operation::LoadBlockHeight(add.cltv_expiry), &[]);
    let session_key = b.append(Operation::LoadPrivateKey(add.session_key), &[]);
    let node_id = b.append(Operation::LoadTargetPubkeyFromContext, &[]);
    b.append(
        Operation::SendUpdateAddHtlc,
        &[
            channel_id,
            htlc_id,
            amount_msat,
            payment_hash,
            cltv_expiry,
            session_key,
            node_id,
            payment_secret,
        ],
    );
}

// -- Gossip --

/// Emits a `channel_announcement` carrying the `ShortChannelId` variable
/// `scid`, and sends it.
pub fn send_channel_announcement(b: &mut ProgramBuilder, scid: usize) {
    let features = b.append(Operation::LoadFeatures(vec![0x01, 0x02]), &[]);
    let chain_hash = b.append(Operation::LoadChainHashFromContext, &[]);
    let node_sk_1 = b.append(Operation::LoadPrivateKey([0x11; 32]), &[]);
    let node_sk_2 = b.append(Operation::LoadPrivateKey([0x22; 32]), &[]);
    let bitcoin_sk_1 = b.append(Operation::LoadPrivateKey([0x33; 32]), &[]);
    let bitcoin_sk_2 = b.append(Operation::LoadPrivateKey([0x44; 32]), &[]);
    let announcement = b.append(
        Operation::BuildChannelAnnouncement,
        &[
            features,
            chain_hash,
            scid,
            node_sk_1,
            node_sk_2,
            bitcoin_sk_1,
            bitcoin_sk_2,
        ],
    );
    b.append(Operation::SendMessage, &[announcement]);
}

// -- Malformed programs --

/// Builds a program from `(operation, inputs)` pairs, skipping the
/// well-formedness checks [`ProgramBuilder`] applies.
///
/// Only for tests asserting the executor rejects a malformed program, which
/// can't use `ProgramBuilder` since it too panics on malformed programs.
pub fn raw_program(instructions: &[(Operation, &[usize])]) -> Program {
    Program {
        instructions: instructions
            .iter()
            .map(|(operation, inputs)| Instruction {
                operation: operation.clone(),
                inputs: inputs.to_vec(),
            })
            .collect(),
    }
}
