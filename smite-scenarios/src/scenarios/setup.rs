//! Snapshot setup: procedural pre-snapshot state preparation for IR fuzzing.

use std::time::Duration;

use smite::bolt::{FeatureBit, Features, Init, InitTlvs, Message, REGTEST_CHAIN_HASH};
use smite::noise::NoiseConnection;
use smite::scenarios::ScenarioError;

use super::{handshake_with_target, ping_pong, static_key};
use crate::executor::ProgramContext;
use crate::profile::Profile;
use crate::targets::{FUNDED_HEIGHT, Target};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Pre-snapshot setup that establishes a ready-to-use connection and produces
/// the [`ProgramContext`] an IR program will read at execution time. Called
/// once from `IrScenario::new()` before the Nyx snapshot is taken.
pub trait SnapshotSetup<T: Target> {
    /// Execute the setup and return the connection and context.
    ///
    /// # Errors
    ///
    /// Setup-specific; propagated to the scenario's `new()`.
    fn setup(target: &T) -> Result<(NoiseConnection, ProgramContext), ScenarioError>;
}

/// Features stripped from our echoed `init` so the target stays on the single
/// funded flow and doesn't emit unrelated noise:
/// - `gossip_queries` (6/7), `gossip_queries_ex` (10/11): Stripped so the
///   target doesn't send `gossip_timestamp_filter` or other gossip noise during
///   execution.
/// - `option_dual_fund` (28/29): Eclair in particular will not allow
///   single-funded flows if either of these feature bits is set.
/// - `option_provide_storage` (42/43): When enabled, peers may send
///   `peer_storage` and `peer_storage_retrieval` messages at arbitrary times.
const STRIPPED_FEATURES: &[FeatureBit] = &[
    Features::GOSSIP_QUERIES,
    Features::GOSSIP_QUERIES_EX,
    Features::OPTION_DUAL_FUND,
    Features::OPTION_PROVIDE_STORAGE,
];

/// Creates an `init` that echoes the received features without
/// [`STRIPPED_FEATURES`], as adjusted by `profile`.
///
/// # Errors
///
/// Returns an error if `profile` names an unknown feature.
fn init_for_profile(received: &Init, profile: &Profile) -> Result<Init, ScenarioError> {
    let keep = feature_bits(&profile.keep_features)?;
    let remove = feature_bits(&profile.remove_features)?;
    let mut globalfeatures = Features::from(received.globalfeatures.clone());
    let mut features = Features::from(received.features.clone());
    let stripped = STRIPPED_FEATURES.iter().filter(|bit| !keep.contains(bit));
    for &bit in stripped.chain(&remove) {
        globalfeatures.clear_feature(bit);
        features.clear_feature(bit);
    }
    Ok(Init {
        globalfeatures: globalfeatures.into_bytes(),
        features: features.into_bytes(),
        tlvs: InitTlvs::default(),
    })
}

/// Looks up the feature bits for `names`.
fn feature_bits(names: &[String]) -> Result<Vec<FeatureBit>, ScenarioError> {
    let mut bits = Vec::new();
    for name in names {
        let bit = Features::bit_from_name(name)
            .ok_or_else(|| ScenarioError::Protocol(format!("unknown feature {name:?}")))?;
        bits.push(bit);
    }
    Ok(bits)
}

/// Setup that snapshots just after the Noise handshake and init exchange are
/// complete.
pub struct PostInitSetup;

impl<T: Target> SnapshotSetup<T> for PostInitSetup {
    fn setup(target: &T) -> Result<(NoiseConnection, ProgramContext), ScenarioError> {
        let (mut conn, target_init) = handshake_with_target(target, TIMEOUT)?;

        // Echo features but strip the bits that would take us off the
        // single-funded `open_channel` path, unless the profile keeps them.
        let profile = Profile::load()?;
        let our_init = init_for_profile(&target_init, &profile)?;
        conn.send_message(&Message::Init(our_init.clone()).encode())?;

        // Drain any remaining post-init noise so the snapshot starts with a
        // clean connection.
        ping_pong(&mut conn, None)?;

        let context = ProgramContext {
            target_pubkey: *target.pubkey(),
            chain_hash: REGTEST_CHAIN_HASH,
            // All targets gate startup on their wallet funding confirming at
            // `FUNDED_HEIGHT`, so this is the floor. Dynamic per-target
            // queries can replace it later.
            block_height: u32::try_from(FUNDED_HEIGHT).expect("fits in u32"),
            // Since we echo the same features the target sent, but strip both
            // required and optional bits to exercise only the single funded
            // flow and avoid unrelated noise, negotiated features are just the
            // features we sent in our init.
            negotiated_features: Features::from(our_init.features),
            local_node_secret: static_key(),
        };

        Ok((conn, context))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echoed_features(profile: &Profile) -> Result<Features, ScenarioError> {
        let received = Init {
            globalfeatures: Vec::new(),
            features: Features::from_bits(&[
                Features::GOSSIP_QUERIES,
                Features::OPTION_ANCHORS,
                Features::OPTION_DUAL_FUND ^ 1,
            ])
            .into_bytes(),
            tlvs: InitTlvs::default(),
        };
        let init = init_for_profile(&received, profile)?;
        Ok(Features::from(init.features))
    }

    #[test]
    fn default_profile_strips_only_the_base_set() {
        assert_eq!(
            echoed_features(&Profile::default()).unwrap(),
            Features::from_bits(&[Features::OPTION_ANCHORS])
        );
    }

    #[test]
    fn profile_keeps_and_removes_features() {
        let profile = Profile {
            keep_features: vec!["option_dual_fund".to_string()],
            remove_features: vec!["option_anchors".to_string()],
            ..Profile::default()
        };
        assert_eq!(
            echoed_features(&profile).unwrap(),
            Features::from_bits(&[Features::OPTION_DUAL_FUND ^ 1])
        );
    }

    #[test]
    fn unknown_feature_is_rejected() {
        let profile = Profile {
            keep_features: vec!["option_dual_fnd".to_string()],
            ..Profile::default()
        };
        assert!(matches!(
            echoed_features(&profile),
            Err(ScenarioError::Protocol(_))
        ));
    }
}
