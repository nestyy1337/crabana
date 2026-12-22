//! Alert triage: statuses by query, close reasons, tags and assignees.
use std::fmt;

use serde::Serialize;
use serde_json::json;

use super::{AlertStatus, AlertStatusUpdate, Security, SetAlertStatus};
use crate::{Request, Scope, http::Method, request::endpoint};

/// Why alerts were closed. Kibana 9.2 and later store it with the alert; older
/// versions ignore it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CloseReason {
    FalsePositive,
    Duplicate,
    TruePositive,
    BenignPositive,
    AutomatedClosure,
    Other,
    /// A reason added in the space's advanced settings, on Kibana 9.4 and
    /// later. Kibana rejects one it does not know, and 9.2 and 9.3 reject all.
    Custom(String),
}

impl CloseReason {
    /// The name Kibana uses, such as `false_positive`.
    pub fn as_str(&self) -> &str {
        match self {
            Self::FalsePositive => "false_positive",
            Self::Duplicate => "duplicate",
            Self::TruePositive => "true_positive",
            Self::BenignPositive => "benign_positive",
            Self::AutomatedClosure => "automated_closure",
            Self::Other => "other",
            Self::Custom(reason) => reason,
        }
    }
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl<'a> Security<'a> {
    /// Sets the workflow status of every alert matching an Elasticsearch query.
    /// Run the same query through [`Self::search_alerts`] first to see how many
    /// alerts it selects, with
    /// [`track_total_hits(true)`](super::SearchAlerts::track_total_hits), because
    /// Kibana otherwise stops counting at 10,000.
    ///
    /// ```no_run
    /// use crabana::security::{AlertStatus, CloseReason};
    /// use serde_json::json;
    ///
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let closed = client
    ///     .security()
    ///     .set_alert_status_by_query(
    ///         AlertStatus::Closed,
    ///         json!({"bool": {"filter": [
    ///             {"term": {"kibana.alert.rule.rule_id": "failed-logins"}},
    ///             {"term": {"kibana.alert.workflow_status": "open"}},
    ///         ]}}),
    ///     )
    ///     .reason(&CloseReason::FalsePositive)
    ///     .send_json()
    ///     .await?;
    /// println!("closed {} of {}", closed.updated, closed.total);
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_alert_status_by_query(
        &self,
        status: AlertStatus,
        query: impl Serialize,
    ) -> SetAlertStatusByQuery<'a> {
        SetAlertStatusByQuery(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "detection_engine", "signals", "status"],
                )
                .field("query", query)
                .field("status", status),
        )
    }

    /// Adds and removes tags on alerts, given the `_id` of each. An empty ID
    /// list fails before HTTP. As with [`Self::set_alert_status`], unknown IDs
    /// are not an error; compare [`AlertStatusUpdate::updated`] with the number
    /// of IDs sent.
    ///
    /// Tags are stored in `kibana.alert.workflow_tags`. Kibana rejects a tag
    /// that is both added and removed.
    ///
    /// Up to 9.3, Kibana answers HTTP 404 in a space where no enabled rule has
    /// run yet, because the space has no alerts index.
    /// [`Self::create_alerts_index`] does not create it there.
    pub fn update_alert_tags<I, S>(&self, ids: I) -> UpdateAlertTags<'a>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let request = self
            .0
            .request(
                Method::POST,
                Scope::Space,
                &["api", "detection_engine", "signals", "tags"],
            )
            // Kibana requires both lists.
            .field("tags", json!({"tags_to_add": [], "tags_to_remove": []}));
        UpdateAlertTags(alert_ids(request, ids))
    }

    /// Assigns and unassigns users on alerts, given the `_id` of each. An empty
    /// ID list fails before HTTP, and unknown IDs are not an error. Kibana
    /// rejects a user that is both assigned and unassigned.
    ///
    /// Users are user profile IDs such as `u_mGBROF_q5bmFCATbLXAcCwKa0k8JvONAwSruelyKA5E_0`,
    /// not usernames. They are stored in `kibana.alert.workflow_assignee_ids`.
    ///
    /// In a space without alerts, this fails as [`Self::update_alert_tags`] does.
    pub fn update_alert_assignees<I, S>(&self, ids: I) -> UpdateAlertAssignees<'a>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let request = self
            .0
            .request(
                Method::POST,
                Scope::Space,
                &["api", "detection_engine", "signals", "assignees"],
            )
            .field("assignees", json!({"add": [], "remove": []}));
        UpdateAlertAssignees(alert_ids(request, ids))
    }
}

fn alert_ids<I, S>(request: Request<'_>, ids: I) -> Request<'_>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let ids: Vec<String> = ids.into_iter().map(Into::into).collect();
    if ids.is_empty() {
        return request.invalid("alert update needs at least one alert ID".into());
    }
    request.field("ids", ids)
}

macro_rules! reason_setter {
    ($($name:ident),*) => {$(
        impl $name<'_> {
            /// Records why the alerts were closed. Ignored for other statuses.
            ///
            /// Kibana stores a reason only when the status changes. An alert that
            /// is already closed keeps its old reason, although
            /// [`AlertStatusUpdate::updated`] counts it. Reopen it first to
            /// correct the reason.
            pub fn reason(self, reason: &CloseReason) -> Self {
                Self(self.0.field("reason", reason.as_str()))
            }
        }
    )*};
}

reason_setter!(SetAlertStatus, SetAlertStatusByQuery);

endpoint! {
    /// `POST /api/detection_engine/signals/status`
    SetAlertStatusByQuery => AlertStatusUpdate
}

impl SetAlertStatusByQuery<'_> {
    /// Keeps going when an alert changes during the update and counts it in
    /// [`AlertStatusUpdate::version_conflicts`]. By default the update stops
    /// with HTTP 409, and alerts already updated stay updated.
    pub fn proceed_on_conflict(self, proceed: bool) -> Self {
        let conflicts = if proceed { "proceed" } else { "abort" };
        Self(self.0.field("conflicts", conflicts))
    }

    /// Runtime fields the query refers to that the alerts index does not map.
    ///
    /// This needs Kibana 8.19.22, 9.4.8, 9.5.5 or a later patch of these minor
    /// versions. Every other version, such as 9.3 or 9.5.4, ignores it without
    /// an error. A condition on such a field then matches nothing, and a
    /// `must_not` around it excludes nothing: the update changes alerts it was
    /// meant to leave alone. Check the version first; searching for the alerts
    /// does not show the problem, because searches support runtime fields
    /// everywhere.
    ///
    /// The same happens on every version for an alert on which the field's
    /// script fails, because Kibana continues without a value. Kibana accepts up
    /// to 100 fields.
    pub fn runtime_mappings(self, mappings: impl Serialize) -> Self {
        Self(self.0.field("runtime_mappings", mappings))
    }
}

endpoint! {
    /// `POST /api/detection_engine/signals/tags`
    UpdateAlertTags => AlertStatusUpdate
}

impl UpdateAlertTags<'_> {
    /// A second call replaces the tags of the first.
    pub fn add_tags<I: IntoIterator<Item = S>, S: Into<String>>(self, tags: I) -> Self {
        Self(self.0.nested_list("tags", "tags_to_add", tags))
    }

    /// A second call replaces the tags of the first.
    pub fn remove_tags<I: IntoIterator<Item = S>, S: Into<String>>(self, tags: I) -> Self {
        Self(self.0.nested_list("tags", "tags_to_remove", tags))
    }
}

endpoint! {
    /// `POST /api/detection_engine/signals/assignees`
    UpdateAlertAssignees => AlertStatusUpdate
}

impl UpdateAlertAssignees<'_> {
    /// A second call replaces the users of the first.
    pub fn assign<I: IntoIterator<Item = S>, S: Into<String>>(self, profile_ids: I) -> Self {
        Self(self.0.nested_list("assignees", "add", profile_ids))
    }

    /// A second call replaces the users of the first.
    pub fn unassign<I: IntoIterator<Item = S>, S: Into<String>>(self, profile_ids: I) -> Self {
        Self(self.0.nested_list("assignees", "remove", profile_ids))
    }
}
