//! Waiting for asynchronous Fleet work. Each wait is bounded by
//! [`PollOptions`]; see [`crate::poll`] for the deadline rules.
use std::fmt;

use super::{ActionStatus, Agent, AgentActionStatus, AgentUpload, BulkActionResult, Fleet};
use crate::{
    Error, Result,
    poll::{self, PollOptions, WaitOutcome},
};

/// Why [`Fleet::wait_for_success`] could not confirm success. Inspect the
/// retained status for per-agent errors; formatting omits those details.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum ActionWaitError {
    #[error(transparent)]
    Request(#[from] Error),
    #[error("Fleet dry run selected {count} agents but submitted no action")]
    DryRun { count: u64 },
    #[error("Fleet action ended {} with {} failed agents", status_label(.0), .0.nb_agents_failed)]
    Unsuccessful(Box<AgentActionStatus>),
    #[error("Fleet action timed out (last status: {})", .last.as_deref().map_or("not seen", status_label))]
    TimedOut {
        last: Option<Box<AgentActionStatus>>,
    },
    #[error("Fleet action disappeared from history (last status: {})", status_label(.0))]
    Vanished(Box<AgentActionStatus>),
}

// An unknown status is arbitrary response text, not a constant safe to log.
fn status_label(action: &AgentActionStatus) -> &str {
    match action.status {
        ActionStatus::Unknown(_) => "UNKNOWN",
        _ => action.status.as_str(),
    }
}

impl fmt::Debug for ActionWaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(error) => f.debug_tuple("Request").field(error).finish(),
            _ => fmt::Display::fmt(self, f),
        }
    }
}

impl Fleet<'_> {
    /// Waits until an agent action finishes.
    ///
    /// Kibana has no lookup by action ID, so each check searches progressively
    /// larger history windows, up to 10,000 action documents, within the
    /// deadline. Bulk actions can occupy multiple documents. An action that was
    /// seen and then can no longer be found, for example because newer actions
    /// pushed it out of that window, ends the
    /// wait as [`WaitOutcome::Vanished`] with its last state.
    ///
    /// A finished action can contain failed agents. Unknown action statuses also
    /// end the wait for inspection; check the status, failure count and errors
    /// on the returned [`AgentActionStatus`]. Use [`Self::wait_for_success`] if
    /// anything short of success should be an error.
    pub async fn wait_for_action(
        &self,
        action_id: &str,
        options: PollOptions,
    ) -> Result<WaitOutcome<AgentActionStatus>> {
        poll::wait(
            options,
            || self.find_action(action_id),
            AgentActionStatus::is_finished,
        )
        .await
    }

    /// Waits for a submitted action to complete without failed agents.
    /// A successful reassign action does not mean the agent has already
    /// switched configurations. Check that separately:
    ///
    /// ```no_run
    /// use crabana::poll::PollOptions;
    ///
    /// # async fn run(client: &crabana::Kibana) -> Result<(), Box<dyn std::error::Error>> {
    /// let fleet = client.fleet();
    /// let policy = fleet.get_agent_policy("web").send_json().await?.item;
    /// let task = fleet.reassign_agent_action("agent-id", &policy.id).send_json().await?;
    /// fleet.wait_for_success(&task, PollOptions::default()).await?;
    ///
    /// let agent = fleet
    ///     .wait_for_agent_policy("agent-id", &policy.id, policy.revision, PollOptions::default())
    ///     .await?
    ///     .finished()
    ///     .ok_or("agent did not switch policies in time")?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn wait_for_success(
        &self,
        submission: &BulkActionResult,
        options: PollOptions,
    ) -> std::result::Result<AgentActionStatus, ActionWaitError> {
        let action_id = match submission {
            BulkActionResult::Action { action_id } => action_id,
            BulkActionResult::DryRun { count } => {
                return Err(ActionWaitError::DryRun { count: *count });
            }
        };

        match self.wait_for_action(action_id, options).await? {
            WaitOutcome::Finished(action) if action.succeeded() => Ok(action),
            WaitOutcome::Finished(action) => Err(ActionWaitError::Unsuccessful(Box::new(action))),
            WaitOutcome::TimedOut { last } => Err(ActionWaitError::TimedOut {
                last: last.map(Box::new),
            }),
            WaitOutcome::Vanished { last } => Err(ActionWaitError::Vanished(Box::new(last))),
        }
    }

    async fn find_action(&self, action_id: &str) -> Result<Option<AgentActionStatus>> {
        for size in [100, 1_000, 10_000] {
            let actions = self
                .agent_action_status()
                .page(0)
                .per_page(size)
                .send_json()
                .await?;
            if let Some(action) = actions.items.into_iter().find(|a| a.action_id == action_id) {
                return Ok(Some(action));
            }
        }
        Ok(None)
    }

    /// Waits until the upload created by a diagnostics action finishes.
    /// Download it with [`download_agent_file`](Self::download_agent_file) once
    /// it is [`Ready`](super::UploadStatus::Ready). An upload that was seen and
    /// then disappears ends the wait as [`WaitOutcome::Vanished`].
    pub async fn wait_for_upload(
        &self,
        agent_id: &str,
        action_id: &str,
        options: PollOptions,
    ) -> Result<WaitOutcome<AgentUpload>> {
        poll::wait(
            options,
            || async {
                let uploads = self.list_agent_uploads(agent_id).send_json().await?;
                Ok(uploads.items.into_iter().find(|u| u.action_id == action_id))
            },
            AgentUpload::is_finished,
        )
        .await
    }

    /// Waits until the agent is online and reports `policy_id` at `revision` or
    /// later. Pass the target policy's current revision. A higher number is
    /// accepted only if a fresh read of that policy confirms it has advanced.
    /// This extra read requires permission to view the target policy.
    ///
    /// Kibana exposes the assigned ID but not the ID from the last check-in.
    /// If both policies have the same revision, this snapshot alone cannot
    /// prove a switch. Check the reassignment action separately.
    pub async fn wait_for_agent_policy(
        &self,
        agent_id: &str,
        policy_id: &str,
        revision: u64,
        options: PollOptions,
    ) -> Result<WaitOutcome<Agent>> {
        let outcome = poll::wait(
            options,
            || async {
                let agent = self.get_agent(agent_id).send_json().await?.item;
                let assigned = agent.policy_id.as_deref() == Some(policy_id)
                    && agent.status.as_deref() == Some("online");

                // Fleet can change the assigned ID before it replaces the old
                // revision. Never accept a revision the target has not reached.
                let ready = match agent.policy_revision {
                    Some(current) if assigned && current > revision => {
                        let target = self.get_agent_policy(policy_id).send_json().await?.item;
                        current <= target.revision
                    }
                    Some(current) => assigned && current == revision,
                    None => false,
                };
                Ok(Some((agent, ready)))
            },
            |(_, ready)| *ready,
        )
        .await?;
        Ok(outcome.map(|(agent, _)| agent))
    }
}
