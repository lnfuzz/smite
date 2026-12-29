//! Generator for the `shutdown` exchange.

use rand::Rng;

use super::Generator;
use super::funding_flow::append_funding_flow;
use crate::Operation;
use crate::builder::ProgramBuilder;
use crate::operation::ShutdownScriptVariant;

/// Generates a funded channel and starts closing it.
///
/// Emits instructions to:
/// 1. Run the funding flow
/// 2. Build and send `shutdown`
/// 3. Receive and parse the counterparty's `shutdown`
///
/// The funding flow mines a random number of blocks, so the `channel_ready`
/// exchange may not complete. The target then need not reply, and
/// `RecvShutdown` is a no-op.
#[derive(Clone, Copy)]
pub struct ShutdownGenerator;

impl Generator for ShutdownGenerator {
    fn generate(&self, builder: &mut ProgramBuilder, rng: &mut impl Rng) {
        let funding = append_funding_flow(builder, rng, false);

        // BOLT 2 requires `shutdown` to carry the upfront shutdown script, if
        // one was sent, and rejects an empty `scriptpubkey`.
        let scriptpubkey = funding.upfront_shutdown_script.unwrap_or_else(|| {
            let variant = loop {
                let variant = ShutdownScriptVariant::random(rng);
                if variant != ShutdownScriptVariant::Empty {
                    break variant;
                }
            };
            builder.append(Operation::LoadShutdownScript(variant), &[])
        });

        // Build and send shutdown.
        builder.append(Operation::SendShutdown, &[funding.channel_id, scriptpubkey]);

        // Receive shutdown.
        builder.append(Operation::RecvShutdown, &[]);
    }
}
