//! Campaign configuration file parsing and validation.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::utils;

/// A parsed and validated smitebot campaign configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CampaignConfig {
    /// Workload target implementation to fuzz.
    pub target: Target,
    /// Scenario binary selected by the workload Dockerfile.
    pub scenario: String,
    /// Path to AFL++ source tree.
    pub aflpp_path: PathBuf,
    /// Path to the smite repository root.
    pub smite_dir: PathBuf,
    /// Number of parallel AFL++ instances to launch.
    pub runners: u16,
    /// Directory containing seed inputs; omit to start from an empty corpus.
    pub seed_dir: Option<PathBuf>,
    /// AFL++ output directory for findings and stats.
    pub output_dir: PathBuf,
    /// Nyx shared directory path; created automatically by `smitebot start`.
    pub sharedir: PathBuf,
    /// Docker image tag override; derived from target and scenario when absent.
    pub image: Option<String>,
    /// Extra environment variables passed to AFL++ instances.
    #[serde(default)]
    pub afl_env: HashMap<String, String>,
    /// Extra CLI flags appended to the `afl-fuzz` command.
    #[serde(default)]
    pub afl_flags: Vec<String>,
    /// Custom tmux session name; defaults to the campaign ID when absent.
    pub tmux_session: Option<String>,
    /// Writes each runner's Nyx hprintf output to `<output_dir>/<id>/nyx.log`.
    #[serde(default)]
    pub nyx_log: bool,
}

/// Lightning Network implementation to target.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    /// Lightning Network Daemon.
    Lnd,
    /// Core Lightning.
    Cln,
    /// LDK Node.
    Ldk,
    /// Eclair.
    Eclair,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lnd => write!(f, "lnd"),
            Self::Cln => write!(f, "cln"),
            Self::Ldk => write!(f, "ldk"),
            Self::Eclair => write!(f, "eclair"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse {}: {source}", path.display())]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("runners must be at least 1")]
    InvalidRunners,
    #[error("scenario must not be empty")]
    EmptyScenario,
    #[error("image must not be empty when specified")]
    EmptyImage,
    #[error("invalid tmux_session: {0}")]
    InvalidTmuxSessionName(String),
}

/// Returns an error string if `smite-scenarios/src/bin/{target}_{scenario}.rs` does not exist
/// under `smite_dir`, listing valid scenarios when discoverable. Returns `None` when valid.
#[must_use]
pub fn check_scenario_exists(smite_dir: &Path, target: Target, scenario: &str) -> Option<String> {
    let bins_dir = smite_dir.join("smite-scenarios").join("src").join("bin");
    let bin = bins_dir.join(format!("{target}_{scenario}.rs"));
    if bin.exists() {
        return None;
    }
    let prefix = format!("{target}_");
    let mut valid: Vec<String> = if let Ok(entries) = bins_dir.read_dir() {
        entries
            .filter_map(|e| {
                let name = e.ok()?.file_name();
                let name = name.to_str()?;
                let sc = name.strip_prefix(&prefix)?.strip_suffix(".rs")?;
                Some(sc.to_owned())
            })
            .collect()
    } else {
        Vec::new()
    };
    valid.sort();
    if valid.is_empty() {
        Some(format!(
            "unknown scenario '{scenario}' for target '{target}': {} does not exist",
            bin.display()
        ))
    } else {
        Some(format!(
            "unknown scenario '{scenario}' for target '{target}': {} does not exist; valid scenarios: {}",
            bin.display(),
            valid.join(", ")
        ))
    }
}

impl CampaignConfig {
    /// Loads and validates a campaign configuration from a TOML file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Self = toml::from_str(&contents).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Returns a unique campaign ID from the target, scenario, and current time.
    #[must_use]
    pub fn campaign_id(&self) -> String {
        let epoch_secs = utils::epoch_secs();
        format!("{}-{}-{epoch_secs}", self.target, self.scenario)
    }

    /// Returns the Docker image tag, using the Smite convention as the default.
    #[must_use]
    pub fn image_tag(&self) -> String {
        self.image
            .clone()
            .unwrap_or_else(|| format!("smite-{}-{}", self.target, self.scenario))
    }

    /// Returns the path to the smite-ir custom mutator shared library.
    #[must_use]
    pub fn ir_mutator_path(&self) -> PathBuf {
        self.smite_dir
            .join("target")
            .join("release")
            .join("libsmite_ir_mutator.so")
    }

    /// Checks that referenced filesystem paths exist and are usable.
    ///
    /// Returns a list of error descriptions. An empty list means all paths are
    /// valid.
    #[must_use]
    pub fn check_paths(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if !self.aflpp_path.exists() {
            errors.push(format!(
                "aflpp_path does not exist: {}",
                self.aflpp_path.display()
            ));
        }
        if !self.smite_dir.exists() {
            errors.push(format!(
                "smite_dir does not exist: {}",
                self.smite_dir.display()
            ));
        }
        if let Some(dir) = &self.seed_dir {
            if !dir.exists() {
                errors.push(format!("seed_dir does not exist: {}", dir.display()));
            } else if dir.read_dir().map_or(true, |mut d| d.next().is_none()) {
                errors.push(format!("seed_dir is empty: {}", dir.display()));
            }
        }
        if self.smite_dir.exists()
            && let Some(err) = check_scenario_exists(&self.smite_dir, self.target, &self.scenario)
        {
            errors.push(err);
        }
        errors
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.runners == 0 {
            return Err(ConfigError::InvalidRunners);
        }
        if self.scenario.is_empty() {
            return Err(ConfigError::EmptyScenario);
        }
        if self.image.as_ref().is_some_and(String::is_empty) {
            return Err(ConfigError::EmptyImage);
        }
        if let Some(session) = &self.tmux_session {
            if session.is_empty() {
                return Err(ConfigError::InvalidTmuxSessionName(
                    "must not be empty".to_string(),
                ));
            }
            // tmux 3.6b and earlier silently replace ':', '.', and '#' with '_'
            // in session names (https://github.com/tmux/tmux/commit/d339ab51).
            // Reject these characters to avoid unexpected session names.
            for c in [':', '.', '#'] {
                if session.contains(c) {
                    return Err(ConfigError::InvalidTmuxSessionName(format!(
                        "contains '{c}': tmux 3.6b and earlier replace this character with '_' in session names"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_config(dir: &Path, content: &str) -> PathBuf {
        let path = dir.join("campaign.toml");
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(content.as_bytes()).unwrap();
        path
    }

    const VALID_CONFIG: &str = r#"
target = "lnd"
scenario = "encrypted_bytes"
aflpp_path = "/home/user/AFLplusplus"
smite_dir = "."
runners = 8
seed_dir = "/tmp/smite-seeds"
output_dir = "/tmp/smite-out"
sharedir = "/tmp/smite-nyx"
"#;

    #[test]
    fn load_parses_valid_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), VALID_CONFIG);

        let config = CampaignConfig::load(&path).unwrap();

        assert_eq!(config.target, Target::Lnd);
        assert_eq!(config.scenario, "encrypted_bytes");
        assert_eq!(config.aflpp_path, PathBuf::from("/home/user/AFLplusplus"));
        assert_eq!(config.smite_dir, PathBuf::from("."));
        assert_eq!(config.runners, 8);
        assert_eq!(
            config.seed_dir.as_deref(),
            Some(Path::new("/tmp/smite-seeds"))
        );
        assert_eq!(config.output_dir, PathBuf::from("/tmp/smite-out"));
        assert_eq!(config.sharedir, PathBuf::from("/tmp/smite-nyx"));
        assert!(config.image.is_none());
        assert!(config.tmux_session.is_none());
    }

    #[test]
    fn serialize_round_trips_through_json() {
        // `resume` persists the campaign config inside state.json and reads it
        // back to rebuild the runner command, so the config must survive a JSON
        // round trip through the derived Serialize/Deserialize.
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), VALID_CONFIG);
        let config = CampaignConfig::load(&path).unwrap();

        let json = serde_json::to_string(&config).unwrap();
        let loaded: CampaignConfig = serde_json::from_str(&json).unwrap();

        assert_eq!(loaded.target, Target::Lnd);
        assert_eq!(loaded.scenario, "encrypted_bytes");
        assert_eq!(loaded.runners, 8);
        assert_eq!(loaded.output_dir, PathBuf::from("/tmp/smite-out"));
    }

    #[test]
    fn load_rejects_missing_required_field() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), "target = \"lnd\"\nscenario = \"noise\"\n");

        let err = CampaignConfig::load(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn load_rejects_invalid_target() {
        let dir = tempfile::tempdir().unwrap();
        let content = VALID_CONFIG.replace("\"lnd\"", "\"btcd\"");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn load_rejects_zero_runners() {
        let dir = tempfile::tempdir().unwrap();
        let content = VALID_CONFIG.replace("runners = 8", "runners = 0");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidRunners));
    }

    #[test]
    fn load_rejects_empty_scenario() {
        let dir = tempfile::tempdir().unwrap();
        let content = VALID_CONFIG.replace("scenario = \"encrypted_bytes\"", "scenario = \"\"");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert!(matches!(err, ConfigError::EmptyScenario));
    }

    #[test]
    fn load_reports_missing_file() {
        let err = CampaignConfig::load(Path::new("/no/such/config.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }));
    }

    #[test]
    fn campaign_id_contains_target_and_scenario() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), VALID_CONFIG);
        let config = CampaignConfig::load(&path).unwrap();

        let id = config.campaign_id();

        assert!(
            id.starts_with("lnd-encrypted_bytes-"),
            "id should start with target-scenario: {id}"
        );
    }

    #[test]
    fn image_tag_derives_default_from_target_and_scenario() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), VALID_CONFIG);

        let config = CampaignConfig::load(&path).unwrap();

        assert_eq!(config.image_tag(), "smite-lnd-encrypted_bytes");
    }

    #[test]
    fn image_tag_uses_override_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}image = \"my-image:latest\"\n");
        let path = write_config(dir.path(), &content);

        let config = CampaignConfig::load(&path).unwrap();

        assert_eq!(config.image_tag(), "my-image:latest");
    }

    #[test]
    fn load_accepts_all_targets() {
        for target in ["lnd", "cln", "ldk", "eclair"] {
            let dir = tempfile::tempdir().unwrap();
            let content = VALID_CONFIG.replace("\"lnd\"", &format!("\"{target}\""));
            let path = write_config(dir.path(), &content);

            let config = CampaignConfig::load(&path).unwrap();
            assert_eq!(config.target.to_string(), target);
        }
    }

    #[test]
    fn load_accepts_missing_seed_dir() {
        let dir = tempfile::tempdir().unwrap();
        let content = VALID_CONFIG.replace("seed_dir = \"/tmp/smite-seeds\"\n", "");
        let path = write_config(dir.path(), &content);

        let config = CampaignConfig::load(&path).unwrap();
        assert!(config.seed_dir.is_none());
    }

    #[test]
    fn load_rejects_empty_image() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}image = \"\"\n");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert!(matches!(err, ConfigError::EmptyImage));
    }

    #[test]
    fn load_parses_tmux_session() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}tmux_session = \"my-campaign\"\n");
        let path = write_config(dir.path(), &content);

        let config = CampaignConfig::load(&path).unwrap();
        assert_eq!(config.tmux_session.as_deref(), Some("my-campaign"));
    }

    #[test]
    fn load_rejects_empty_tmux_session() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}tmux_session = \"\"\n");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert_eq!(err.to_string(), "invalid tmux_session: must not be empty");
    }

    #[test]
    fn load_rejects_tmux_session_with_colon() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}tmux_session = \"my:session\"\n");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid tmux_session: contains ':': tmux 3.6b and earlier replace \
             this character with '_' in session names"
        );
    }

    #[test]
    fn load_rejects_tmux_session_with_dot() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}tmux_session = \"my.session\"\n");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid tmux_session: contains '.': tmux 3.6b and earlier replace \
             this character with '_' in session names"
        );
    }

    #[test]
    fn load_rejects_tmux_session_with_hash() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}tmux_session = \"my#session\"\n");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid tmux_session: contains '#': tmux 3.6b and earlier replace \
             this character with '_' in session names"
        );
    }

    #[test]
    fn load_defaults_nyx_log_to_false() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), VALID_CONFIG);

        let config = CampaignConfig::load(&path).unwrap();

        assert!(!config.nyx_log);
    }

    #[test]
    fn load_parses_nyx_log() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}nyx_log = true\n");
        let path = write_config(dir.path(), &content);

        let config = CampaignConfig::load(&path).unwrap();

        assert!(config.nyx_log);
    }

    #[test]
    fn load_defaults_afl_env_and_flags_to_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_config(dir.path(), VALID_CONFIG);

        let config = CampaignConfig::load(&path).unwrap();

        assert!(config.afl_env.is_empty());
        assert_eq!(config.afl_flags, Vec::<String>::new());
    }

    #[test]
    fn load_parses_afl_env_and_flags() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!(
            "{VALID_CONFIG}\nafl_flags = [\"-t\", \"1000+\"]\n\n[afl_env]\nAFL_KEEP_TIMEOUTS = \"1\"\n"
        );
        let path = write_config(dir.path(), &content);

        let config = CampaignConfig::load(&path).unwrap();

        assert_eq!(config.afl_env.get("AFL_KEEP_TIMEOUTS").unwrap(), "1");
        assert_eq!(config.afl_flags, vec!["-t", "1000+"]);
    }

    #[test]
    fn check_paths_rejects_unknown_scenario() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("smite-scenarios").join("src").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("lnd_init.rs"), b"").unwrap();

        let content = VALID_CONFIG
            .replace("scenario = \"encrypted_bytes\"", "scenario = \"unknown\"")
            .replace("/home/user/AFLplusplus", &dir.path().display().to_string())
            .replace(
                "smite_dir = \".\"",
                &format!("smite_dir = \"{}\"", dir.path().display()),
            );
        let path = write_config(dir.path(), &content);
        let config = CampaignConfig::load(&path).unwrap();

        let errors = config.check_paths();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("unknown scenario") && e.contains("valid scenarios: init")),
            "expected scenario error with valid list, got: {errors:?}"
        );
    }

    #[test]
    fn check_paths_accepts_known_scenario() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("smite-scenarios").join("src").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("lnd_encrypted_bytes.rs"), b"").unwrap();

        let content = VALID_CONFIG
            .replace("/home/user/AFLplusplus", &dir.path().display().to_string())
            .replace(
                "smite_dir = \".\"",
                &format!("smite_dir = \"{}\"", dir.path().display()),
            )
            .replace("seed_dir = \"/tmp/smite-seeds\"\n", "");
        let path = write_config(dir.path(), &content);
        let config = CampaignConfig::load(&path).unwrap();

        let errors = config.check_paths();
        assert!(
            !errors.iter().any(|e| e.contains("scenario")),
            "unexpected scenario error: {errors:?}"
        );
    }

    #[test]
    fn load_rejects_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("{VALID_CONFIG}extra_field = true\n");
        let path = write_config(dir.path(), &content);

        let err = CampaignConfig::load(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn check_paths_reports_missing_aflpp_path() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-aflpp");
        let content =
            VALID_CONFIG.replace("/home/user/AFLplusplus", &missing.display().to_string());
        let path = write_config(dir.path(), &content);
        let config = CampaignConfig::load(&path).unwrap();

        let errors = config.check_paths();
        assert!(errors.iter().any(|e| e.contains("aflpp_path")));
    }

    #[test]
    fn check_paths_reports_missing_seed_dir() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-seeds");
        let content = VALID_CONFIG.replace("/tmp/smite-seeds", &missing.display().to_string());
        let path = write_config(dir.path(), &content);
        let config = CampaignConfig::load(&path).unwrap();

        let errors = config.check_paths();
        assert!(errors.iter().any(|e| e.contains("seed_dir")));
    }

    #[test]
    fn check_paths_reports_empty_seed_dir() {
        let dir = tempfile::tempdir().unwrap();
        let seed = dir.path().join("seeds");
        fs::create_dir(&seed).unwrap();
        let content = VALID_CONFIG.replace("/tmp/smite-seeds", &seed.display().to_string());
        let path = write_config(dir.path(), &content);
        let config = CampaignConfig::load(&path).unwrap();

        let errors = config.check_paths();
        assert!(errors.iter().any(|e| e.contains("seed_dir is empty")));
    }

    #[test]
    fn check_paths_accepts_non_empty_seed_dir() {
        let dir = tempfile::tempdir().unwrap();
        let seed = dir.path().join("seeds");
        fs::create_dir(&seed).unwrap();
        fs::write(seed.join("input0"), b"\x00").unwrap();
        let bin_dir = dir.path().join("smite-scenarios").join("src").join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("lnd_encrypted_bytes.rs"), b"").unwrap();
        let content = VALID_CONFIG
            .replace("/tmp/smite-seeds", &seed.display().to_string())
            .replace("/home/user/AFLplusplus", &dir.path().display().to_string())
            .replace(
                "smite_dir = \".\"",
                &format!("smite_dir = \"{}\"", dir.path().display()),
            );
        let path = write_config(dir.path(), &content);
        let config = CampaignConfig::load(&path).unwrap();

        let errors = config.check_paths();
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn check_paths_skips_seed_dir_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let content = VALID_CONFIG
            .replace("seed_dir = \"/tmp/smite-seeds\"\n", "")
            .replace("/home/user/AFLplusplus", &dir.path().display().to_string())
            .replace(
                "smite_dir = \".\"",
                &format!("smite_dir = \"{}\"", dir.path().display()),
            );
        let path = write_config(dir.path(), &content);
        let config = CampaignConfig::load(&path).unwrap();

        let errors = config.check_paths();
        assert!(!errors.iter().any(|e| e.contains("seed_dir")));
    }

    #[test]
    fn config_error_messages_include_file_path() {
        let err = CampaignConfig::load(Path::new("/tmp/bad.toml")).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("/tmp/bad.toml"),
            "error should include path: {msg}"
        );
    }
}
