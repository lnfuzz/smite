//! Campaign resume: relaunch a stopped campaign in place.
//!
//! Reads the campaign's stored config and runner layout from its `state.json`
//! and relaunches each runner with `afl-fuzz -i -`, so every runner continues
//! from the queue already in its output directory rather than re-seeding. The
//! Docker image, Nyx sharedir, and seed setup are all reused from the original
//! `start`, not rebuilt.

use clap::Args;

use crate::commands::start::{FuzzInput, existing_campaign_runner, launch_runners};
use crate::error::CliError;
use crate::state::{CampaignState, Status};
use crate::tmux;
use crate::utils;

/// Command handler for `smitebot resume`.
pub struct ResumeCommand;

/// CLI arguments for `smitebot resume`.
#[derive(Debug, Args)]
pub struct ResumeArgs {
    /// Campaign ID to resume (as reported by `smitebot start` and `status`).
    campaign_id: String,
}

impl ResumeCommand {
    /// Relaunches a stopped campaign's runners with `afl-fuzz -i -`.
    ///
    /// Errors if the campaign is not stopped, predates `resume` (no stored
    /// config), has no runner output to resume from, or is missing its Nyx
    /// sharedir.
    pub fn execute(args: &ResumeArgs) -> Result<(), CliError> {
        let mut state = CampaignState::load_campaign(&args.campaign_id)?;

        if state.status != Status::Stopped {
            return Err(CliError::Msg(format!(
                "campaign {} is {}; only a stopped campaign can be resumed \
                 (stop it first with: smitebot stop {})",
                state.id,
                status_word(state.status),
                state.id,
            )));
        }

        // The stored config carries the strategy env/flags the runner command is
        // built from; campaigns started before this field existed cannot be rebuilt.
        let Some(config) = state.config.clone() else {
            return Err(CliError::Msg(format!(
                "campaign {} predates resume support (no stored config); \
                 start a fresh campaign instead",
                state.id,
            )));
        };

        if !tmux::is_available() {
            return Err(CliError::Msg(
                "tmux is not available; install it or run `smitebot doctor` for details"
                    .to_string(),
            ));
        }

        if tmux::session_exists(&state.tmux_session) {
            return Err(CliError::Msg(format!(
                "tmux session '{}' already exists — campaign {} may still be running; \
                 stop it first with: smitebot stop {}",
                state.tmux_session, state.id, state.id,
            )));
        }

        // `-i -` resumes from the queue in the output directory, so there must be
        // prior runner output present to resume from.
        if existing_campaign_runner(&config.output_dir, config.runners).is_none() {
            return Err(CliError::Msg(format!(
                "no runner output under {} to resume; start a fresh campaign instead",
                config.output_dir.display(),
            )));
        }

        // The Nyx snapshot sharedir is built by `start` and reused here; resume
        // does not rebuild it.
        if !config.sharedir.exists() {
            return Err(CliError::Msg(format!(
                "Nyx sharedir {} is missing; it is built by `smitebot start` and \
                 cannot be rebuilt by resume — start a fresh campaign",
                config.sharedir.display(),
            )));
        }

        log::info!("resuming campaign {}", state.id);

        // This run's clock starts now; clear the stop timestamp while running.
        state.start_time = utils::epoch_secs();
        state.stop_time = None;
        state.status = Status::Starting;

        launch_runners(&config, FuzzInput::Resume, &mut state)?;
        let state_path = state.save_campaign(&state.id)?;

        log::info!("campaign {} is running", state.id);
        log::info!("state saved to {}", state_path.display());

        log::info!("attaching to tmux session '{}'", state.tmux_session);
        if let Err(e) = tmux::attach(&state.tmux_session) {
            log::warn!("failed to attach to tmux session: {e}");
        }

        Ok(())
    }
}

/// Lowercase label for a campaign status, used in the not-resumable error.
fn status_word(status: Status) -> &'static str {
    match status {
        Status::Starting => "starting",
        Status::Running => "running",
        Status::Failed => "failed",
        Status::Stopped => "stopped",
    }
}
