//! Target profiles.

use serde::Deserialize;

/// Target configuration and `init` features to fuzz with.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    /// Extra command-line flags for the target (config lines for Eclair).
    pub target_config: Vec<String>,
    /// Features to keep in our `init` that are stripped by default.
    pub keep_features: Vec<String>,
    /// Features to strip from our `init` in addition to the default ones.
    pub remove_features: Vec<String>,
}

impl Profile {
    /// Loads the profile from the JSON file at `SMITE_PROFILE`, or returns the
    /// default profile if the variable is unset.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or parsed.
    pub fn load() -> std::io::Result<Self> {
        let Some(path) = std::env::var_os("SMITE_PROFILE") else {
            return Ok(Self::default());
        };
        serde_json::from_slice(&std::fs::read(&path)?)
            .map_err(|e| std::io::Error::other(format!("invalid profile {}: {e}", path.display())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_partial_profile() {
        let json = r#"{"target_config": ["--experimental-simple-close"]}"#;
        assert_eq!(
            serde_json::from_str::<Profile>(json).unwrap(),
            Profile {
                target_config: vec!["--experimental-simple-close".to_string()],
                ..Profile::default()
            }
        );
    }

    #[test]
    fn rejects_unknown_field() {
        assert!(serde_json::from_str::<Profile>(r#"{"keep_feature": []}"#).is_err());
    }
}
