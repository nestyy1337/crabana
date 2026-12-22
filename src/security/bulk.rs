//! One action on many rules.
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{DetectionRule, RuleSchedule, Security, date_math};
use crate::{
    Request, Scope,
    http::Method,
    request::{endpoint, is_blank_query},
};

/// The rules a bulk action applies to.
///
/// Kibana reads a missing or blank query as every rule, so an unset variable
/// could delete them all. A blank query therefore fails with
/// [`Error::InvalidRequest`](crate::Error::InvalidRequest) before HTTP, as does
/// an empty ID list; use [`All`](Self::All) to select every rule deliberately.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleSelection {
    /// Saved-object IDs ([`DetectionRule::id`]), not stable `rule_id` values.
    /// Kibana accepts up to 1,000, and only 100 before 9.4.3.
    Ids(Vec<String>),
    /// A KQL filter over rule attributes, as for
    /// [`FindRules::filter`](super::FindRules::filter). Kibana fails with HTTP
    /// 400 above 10,000 matches, or 2,000 for [`RuleOperation::Edit`]. Enabling,
    /// disabling and deleting can fail above 1,000 even if the dry run passes.
    Query(String),
    /// Every rule in the space, including prebuilt ones. The limits of
    /// [`Query`](Self::Query) apply.
    All,
}

impl RuleSelection {
    fn apply(self, request: Request<'_>) -> Request<'_> {
        match self {
            Self::Ids(ids) if ids.is_empty() => {
                request.invalid("a bulk rule action needs at least one rule ID".into())
            }
            Self::Ids(ids) => request.field("ids", ids),
            Self::Query(query) if is_blank_query(&query) => request.invalid(
                "a blank rule query selects every rule; use RuleSelection::All for that".into(),
            ),
            Self::Query(query) => request.field("query", query),
            Self::All => request.field("query", ""),
        }
    }
}

/// What [`Security::bulk_rule_action`] does to each selected rule.
///
/// Kibana's bulk export is left out because it answers with NDJSON; use
/// [`Security::export_rules`].
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum RuleOperation {
    Enable,
    Disable,
    Delete,
    /// Creates a disabled copy of each rule.
    Duplicate {
        include_exceptions: bool,
        /// Has no effect unless `include_exceptions` is set.
        include_expired_exceptions: bool,
    },
    /// Applies the edits in order. More than one schedule fails before HTTP,
    /// because Kibana saves the last one but plans the next run by the first.
    Edit(Vec<RuleEdit>),
    /// Schedules enabled rules to run over a past time range, given as ISO 8601
    /// times. The response does not wait for the runs.
    Run {
        start: String,
        end: String,
    },
    /// Schedules enabled rules to run over the gaps in their past executions
    /// within a time range, given as ISO 8601 times. Kibana handles up to 1,000
    /// gaps per rule, or 10,000 when one rule is selected. Kibana 9.0 does not
    /// support it.
    FillGaps {
        start: String,
        end: String,
    },
}

impl RuleOperation {
    fn apply(self, request: Request<'_>) -> Request<'_> {
        let range = |start, end| json!({"start_date": start, "end_date": end});
        match self {
            Self::Enable => request.field("action", "enable"),
            Self::Disable => request.field("action", "disable"),
            Self::Delete => request.field("action", "delete"),
            Self::Duplicate {
                include_exceptions,
                include_expired_exceptions,
            } => request.field("action", "duplicate").field(
                "duplicate",
                json!({
                    "include_exceptions": include_exceptions,
                    "include_expired_exceptions": include_expired_exceptions,
                }),
            ),
            Self::Edit(edits) => {
                let schedules = edits.iter().filter(|edit| edit.kind == "set_schedule");
                let request = if schedules.count() > 1 {
                    request.invalid("a bulk edit can set only one schedule".into())
                } else {
                    request
                };
                request.field("action", "edit").field("edit", edits)
            }
            Self::Run { start, end } => request
                .field("action", "run")
                .field("run", range(start, end)),
            Self::FillGaps { start, end } => request
                .field("action", "fill_gaps")
                .field("fill_gaps", range(start, end)),
        }
    }
}

/// One change for [`RuleOperation::Edit`]. Kibana 9.0 does not support the
/// alert suppression edits.
///
/// `Debug` output omits the value, which can hold credentials, such as those in
/// the actions of `set_rule_actions`.
///
/// ```
/// use crabana::security::RuleEdit;
/// use serde_json::{json, to_value};
///
/// let tags = RuleEdit::add_tags(["reviewed"]);
/// assert_eq!(to_value(tags)?, json!({"type": "add_tags", "value": ["reviewed"]}));
/// // Edits without a constructor use Kibana's own type and value.
/// let fields = RuleEdit::new("add_investigation_fields", json!({"field_names": ["host.name"]}));
/// assert_eq!(to_value(fields)?["type"], "add_investigation_fields");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, PartialEq, Serialize)]
pub struct RuleEdit {
    #[serde(rename = "type")]
    kind: String,
    value: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    overwrite_data_views: Option<bool>,
}

impl fmt::Debug for RuleEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleEdit")
            .field("kind", &self.kind)
            .field("overwrite_data_views", &self.overwrite_data_views)
            .finish_non_exhaustive()
    }
}

impl RuleEdit {
    /// An edit by its Kibana type, such as `set_rule_actions` or
    /// `set_alert_suppression`.
    pub fn new(kind: impl Into<String>, value: Value) -> Self {
        Self {
            kind: kind.into(),
            value,
            overwrite_data_views: None,
        }
    }

    /// For edits of index patterns: also changes rules that use a data view.
    /// Kibana skips those rules otherwise.
    ///
    /// Adding and setting patterns replaces the data view with them. Deleting
    /// patterns removes the data view too, even if no pattern matches. A rule
    /// that had only a data view is then left without a source and searches the
    /// space's default indices, so use [`Self::set_index_patterns`] to move
    /// rules off a data view.
    pub fn overwrite_data_views(mut self, overwrite: bool) -> Self {
        self.overwrite_data_views = Some(overwrite);
        self
    }

    pub fn add_tags<I: IntoIterator<Item = S>, S: Into<String>>(tags: I) -> Self {
        Self::list("add_tags", tags)
    }

    pub fn delete_tags<I: IntoIterator<Item = S>, S: Into<String>>(tags: I) -> Self {
        Self::list("delete_tags", tags)
    }

    /// Replaces every tag.
    pub fn set_tags<I: IntoIterator<Item = S>, S: Into<String>>(tags: I) -> Self {
        Self::list("set_tags", tags)
    }

    pub fn add_index_patterns<I: IntoIterator<Item = S>, S: Into<String>>(patterns: I) -> Self {
        Self::list("add_index_patterns", patterns)
    }

    pub fn delete_index_patterns<I: IntoIterator<Item = S>, S: Into<String>>(patterns: I) -> Self {
        Self::list("delete_index_patterns", patterns)
    }

    /// Replaces every index pattern.
    pub fn set_index_patterns<I: IntoIterator<Item = S>, S: Into<String>>(patterns: I) -> Self {
        Self::list("set_index_patterns", patterns)
    }

    /// Kibana rejects a schedule without additional lookback here, although it
    /// accepts one on a single rule.
    pub fn set_schedule(schedule: RuleSchedule) -> Self {
        Self::new(
            "set_schedule",
            json!({
                "interval": schedule.interval_value(),
                "lookback": date_math(schedule.additional_lookback),
            }),
        )
    }

    fn list<I: IntoIterator<Item = S>, S: Into<String>>(kind: &str, values: I) -> Self {
        Self::new(kind, values.into_iter().map(Into::into).collect())
    }
}

/// The outcome of [`Security::bulk_rule_action`] when no rule failed.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RuleBulkResult {
    pub attributes: RuleBulkAttributes,
    /// Fields such as `success` and `rules_count`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RuleBulkAttributes {
    pub summary: RuleBulkSummary,
    pub results: RuleBulkRules,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RuleBulkSummary {
    pub total: u64,
    pub succeeded: u64,
    /// Rules the action would not have changed.
    pub skipped: u64,
    pub failed: u64,
}

/// The rules after the action. Every list is empty for a dry run.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RuleBulkRules {
    pub updated: Vec<DetectionRule>,
    pub created: Vec<DetectionRule>,
    pub deleted: Vec<DetectionRule>,
    /// Kibana's `id`, `name` and `skip_reason` for each skipped rule.
    pub skipped: Vec<Value>,
}

impl<'a> Security<'a> {
    /// Applies one action to many rules.
    ///
    /// If any rule fails, Kibana answers HTTP 500 even though the others were
    /// changed, so an [`Error::Api`](crate::Error::Api) here does not mean that
    /// nothing happened. The error's [`body`](crate::Error::body) lists the
    /// failed rules under `attributes.errors`; it is cut at 16 KiB, which a
    /// run over a hundred rules can exceed, and [`message`](crate::Error::message)
    /// is `None` then. A [`dry_run`](BulkRuleAction::dry_run) finds many of
    /// these failures first. Select fewer rules to see all of them.
    ///
    /// Large selections can take longer than the default timeout. Raise it with
    /// [`request_timeout`](BulkRuleAction::request_timeout).
    ///
    /// ```no_run
    /// use crabana::security::{RuleOperation, RuleEdit, RuleSelection};
    ///
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let noisy = RuleSelection::Query(r#"alert.attributes.tags: "noisy""#.into());
    /// let edits = vec![RuleEdit::add_tags(["under review"])];
    /// let result = client
    ///     .security()
    ///     .bulk_rule_action(noisy, RuleOperation::Edit(edits))
    ///     .send_json()
    ///     .await?;
    /// println!("{} rules tagged", result.attributes.summary.succeeded);
    /// # Ok(())
    /// # }
    /// ```
    pub fn bulk_rule_action(
        &self,
        rules: RuleSelection,
        operation: RuleOperation,
    ) -> BulkRuleAction<'a> {
        let request = self.0.request(
            Method::POST,
            Scope::Space,
            &["api", "detection_engine", "rules", "_bulk_action"],
        );
        BulkRuleAction(operation.apply(rules.apply(request)))
    }
}

endpoint! {
    /// `POST /api/detection_engine/rules/_bulk_action`
    BulkRuleAction => RuleBulkResult
}

impl BulkRuleAction<'_> {
    /// Counts the rules and checks whether each allows the operation, without
    /// changing any. This does not check everything: a deletion is only counted,
    /// and the time range of a run is not looked at.
    pub fn dry_run(self, dry_run: bool) -> Self {
        Self(self.0.param("dry_run", dry_run))
    }
}
