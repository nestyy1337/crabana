//! Security detection rules. These are distinct from generic Kibana alerting rules.
//!
//! [`QueryRule`] creates query, threshold, EQL and new terms rules. Other types can use JSON with
//! [`Security::create_rule`]. Use [`RuleSelector`] to distinguish a saved-object
//! ID from the stable rule ID. Imports can succeed for rules while failing for
//! their dependencies; inspect [`RuleImportResult`] before treating the import
//! as complete.
//!
//! [`Security::search_alerts`] queries the space's detection alerts. With
//! [`exceptions::query`](crate::exceptions::query) it shows which alerts an
//! exception would have suppressed. This only works for fields copied to alerts.
//! Threshold alerts, for example, keep only the grouping fields from the event.
//!
//! ```no_run
//! use crabana::{Kibana, exceptions::{self, Entry, Operator}};
//! use serde_json::json;
//!
//! # async fn run(client: Kibana) -> crabana::Result<()> {
//! let entries = [Entry::Match {
//!     field: "process.name".into(),
//!     operator: Operator::Included,
//!     value: "git".into(),
//! }];
//! let exception = exceptions::item_query(&entries, &[])?;
//! let matched = client
//!     .security()
//!     .search_alerts()
//!     .query(json!({"bool": {"filter": [
//!         {"term": {"kibana.alert.rule.rule_id": "failed-logins"}},
//!         {"term": {"kibana.alert.workflow_status": "open"}},
//!         exception,
//!     ]}}))
//!     .size(0)
//!     .track_total_hits(true)
//!     .send_json()
//!     .await?;
//! println!("{} open alerts would be suppressed", matched.total());
//! # Ok(())
//! # }
//! ```
mod bulk;
mod export;
mod library;
mod rules;
mod triage;

pub use bulk::{
    BulkRuleAction, RuleBulkAttributes, RuleBulkResult, RuleBulkRules, RuleBulkSummary, RuleEdit,
    RuleOperation, RuleSelection,
};
pub use export::{ExportSummary, MissingRule, RuleExport};
pub use library::{
    InstallPrebuiltRules, PrebuiltInstall, PrebuiltRuleCounts, PrebuiltRulesStatus, PreviewRule,
    RulePreviewLog, RulePreviewResult, RuleTags,
};
pub use rules::{
    QueryLanguage, QueryRule, RuleFields, RuleKind, Threat, ThreatReference, ThreatTechnique,
    Threshold,
};
pub use triage::{CloseReason, SetAlertStatusByQuery, UpdateAlertAssignees, UpdateAlertTags};

use std::{fmt, time::Duration};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use crate::{
    Error, ImportFailure, Kibana, Result, Scope, SortOrder, exceptions::ListReference,
    http::Method, pagination::paginated, request::endpoint,
};

/// Rule and case severity, ordered from `Low` to `Critical`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// The name Kibana uses, such as `critical`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// A detection rule's risk score, from 0 to 100.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RiskScore(u8);

impl RiskScore {
    /// Fails with [`Error::InvalidRequest`] above 100.
    pub fn new(score: u8) -> Result<Self> {
        if score > 100 {
            return Err(Error::InvalidRequest(format!(
                "risk score {score} is above 100"
            )));
        }
        Ok(Self(score))
    }

    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for RiskScore {
    type Error = Error;

    fn try_from(score: u8) -> Result<Self> {
        Self::new(score)
    }
}

/// When a rule runs and how far back each run searches.
///
/// Kibana configures these separately: `interval` is how often the rule runs
/// and `from` is the start of each run's search window. A window no longer
/// than the interval leaves gaps between runs whenever a run starts late or
/// events arrive late, so this type derives `from` as the interval plus an
/// additional lookback by which consecutive windows overlap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleSchedule {
    interval: u64,
    additional_lookback: u64,
}

impl RuleSchedule {
    /// Fails with [`Error::InvalidRequest`] unless both durations are whole
    /// seconds and the interval is at least one second.
    pub fn new(interval: Duration, additional_lookback: Duration) -> Result<Self> {
        if interval.subsec_nanos() != 0 || additional_lookback.subsec_nanos() != 0 {
            return Err(Error::InvalidRequest(
                "rule schedules use whole seconds".into(),
            ));
        }
        if interval.is_zero() {
            return Err(Error::InvalidRequest(
                "a rule interval must be at least one second".into(),
            ));
        }
        Ok(Self {
            interval: interval.as_secs(),
            additional_lookback: additional_lookback.as_secs(),
        })
    }

    /// Runs every `interval`, with windows overlapping by one minute.
    pub fn every(interval: Duration) -> Result<Self> {
        Self::new(interval, Duration::from_secs(60))
    }

    pub fn interval(self) -> Duration {
        Duration::from_secs(self.interval)
    }

    /// How far back each run searches: the interval plus the additional lookback.
    pub fn lookback(self) -> Duration {
        Duration::from_secs(self.interval.saturating_add(self.additional_lookback))
    }

    /// Kibana's `interval`, for example `5m`.
    pub fn interval_value(self) -> String {
        date_math(self.interval)
    }

    /// Kibana's `from`, for example `now-6m`.
    pub fn lookback_value(self) -> String {
        format!("now-{}", date_math(self.lookback().as_secs()))
    }
}

impl Default for RuleSchedule {
    /// Every five minutes, searching the last six.
    fn default() -> Self {
        Self {
            interval: 300,
            additional_lookback: 60,
        }
    }
}

/// Seconds in the largest whole Elastic time unit.
fn date_math(seconds: u64) -> String {
    match seconds {
        s if s % 3600 == 0 => format!("{}h", s / 3600),
        s if s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// A detection rule returned by Kibana. Type-specific fields are retained in `extra`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DetectionRule {
    /// Kibana saved-object ID, used by [`RuleSelector::Id`].
    pub id: String,
    /// Stable rule identifier used by [`RuleSelector::RuleId`] and exports/imports.
    pub rule_id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub severity: Severity,
    /// An integer from 0 to 100, decoded as an integer so a rule read back
    /// serializes the same way it was written.
    pub risk_score: u8,
    #[serde(rename = "type")]
    pub rule_type: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Exception lists applied to this rule. A patch replaces the whole array.
    #[serde(default)]
    pub exceptions_list: Vec<ListReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_summary: Option<RuleExecutionSummary>,
    /// Type-specific and newer fields.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Fields Kibana sets on a rule. The body of an update has none of them, except
/// for `id`, which selects the rule and excludes `rule_id`.
const RESPONSE_ONLY_FIELDS: &[&str] = &[
    "id",
    "created_at",
    "created_by",
    "updated_at",
    "updated_by",
    "execution_summary",
    "immutable",
    "revision",
    "rule_source",
];

impl DetectionRule {
    /// This rule as a body for [`Security::update_rule`], to change and send
    /// back. It selects the rule by its `rule_id` and leaves out the fields that
    /// Kibana sets itself.
    ///
    /// Kibana does not check whether the rule changed since it was read. To
    /// change a few fields, prefer [`Security::patch_rule`], which leaves the
    /// others alone.
    ///
    /// Fails with [`Error::InvalidRequest`] if `extra` repeats a modeled
    /// field that has a value.
    ///
    /// ```no_run
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// use crabana::security::RuleSelector;
    /// use serde_json::json;
    ///
    /// let security = client.security();
    /// let rule = security.get_rule(RuleSelector::RuleId("failed-logins")).send_json().await?;
    /// let mut body = rule.to_replacement()?;
    /// body.insert("index".into(), json!(["logs-*", "winlogbeat-*"]));
    /// security.update_rule(&body).send().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn to_replacement(&self) -> Result<Map<String, Value>> {
        let Value::Object(rule) = crate::http::to_json(self)? else {
            unreachable!("a struct serializes as an object");
        };

        // Kibana rejects null for a field this type sets to `None`.
        let body = rule
            .into_iter()
            .filter(|(name, value)| {
                !value.is_null() && !RESPONSE_ONLY_FIELDS.contains(&name.as_str())
            })
            .collect();
        Ok(body)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RuleExecutionSummary {
    pub last_execution: RuleExecution,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The latest execution health. A successful execution need not have produced alerts.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RuleExecution {
    pub status: String,
    pub date: String,
    pub message: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Selects a rule by saved-object `id` or by its stable `rule_id`.
#[derive(Clone, Copy, Debug)]
pub enum RuleSelector<'a> {
    Id(&'a str),
    RuleId(&'a str),
}

impl<'a> RuleSelector<'a> {
    fn pair(self) -> (&'static str, &'a str) {
        match self {
            Self::Id(v) => ("id", v),
            Self::RuleId(v) => ("rule_id", v),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RulePage {
    pub data: Vec<DetectionRule>,
    pub page: u32,
    #[serde(rename = "perPage", alias = "per_page")]
    pub per_page: u32,
    pub total: u64,
}

/// HTTP 200 can contain failed imports. `success` covers only rules; inspect
/// exception and connector outcomes separately.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RuleImportResult {
    pub success: bool,
    pub success_count: u64,
    #[serde(default)]
    pub errors: Vec<ImportFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exceptions_success: Option<bool>,
    #[serde(default)]
    pub exceptions_errors: Vec<ImportFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_connectors_success: Option<bool>,
    #[serde(default)]
    pub action_connectors_errors: Vec<ImportFailure>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Copy, Debug)]
pub struct Security<'a>(pub(crate) &'a Kibana);

impl<'a> Security<'a> {
    /// The current user's detection-engine privileges.
    pub fn privileges(&self) -> GetPrivileges<'a> {
        GetPrivileges(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "detection_engine", "privileges"],
        ))
    }

    /// Creates the space's alert index and mappings if they do not exist.
    pub fn create_alerts_index(&self) -> CreateAlertsIndex<'a> {
        CreateAlertsIndex(self.0.request(
            Method::POST,
            Scope::Space,
            &["api", "detection_engine", "index"],
        ))
    }

    /// One page of rules. Page through `total` to read the whole collection.
    ///
    /// Rules are sorted by `created_at`, ascending, unless
    /// [`FindRules::sort_field`] is set. Without a sort, Kibana returns pages
    /// in an unstable order, so paging repeats some rules and skips others.
    /// Another sort field with repeated values can do the same.
    pub fn find_rules(&self) -> FindRules<'a> {
        FindRules(
            self.0
                .request(
                    Method::GET,
                    Scope::Space,
                    &["api", "detection_engine", "rules", "_find"],
                )
                .param("sort_field", "created_at")
                .param("sort_order", SortOrder::Asc.as_str()),
        )
    }

    pub fn get_rule(&self, rule: RuleSelector<'_>) -> GetRule<'a> {
        GetRule(
            self.0
                .request(
                    Method::GET,
                    Scope::Space,
                    &["api", "detection_engine", "rules"],
                )
                .selector(rule.pair()),
        )
    }

    /// Creates a rule from a [`QueryRule`] or any rule definition serializable as JSON.
    pub fn create_rule<B: Serialize + ?Sized>(&self, rule: &B) -> CreateRule<'a> {
        CreateRule(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "detection_engine", "rules"],
                )
                .json(rule),
        )
    }

    /// Replaces a rule by its `rule_id` or saved-object `id`. Supply exactly
    /// one of those fields in the body. Prefer [`Self::patch_rule`] if you do
    /// not manage the entire definition: PUT resets omitted fields.
    ///
    /// ```no_run
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// use crabana::security::QueryRule;
    ///
    /// let rule = QueryRule::new("Login failures", "Per source", "event.outcome: failure")
    ///     .rule_id("login-failures")
    ///     .threshold(["source.ip"], 10)?
    ///     .enabled(true);
    /// let updated = client.security().update_rule(&rule).send_json().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn update_rule<B: Serialize + ?Sized>(&self, rule: &B) -> UpdateRule<'a> {
        let request = self
            .0
            .request(
                Method::PUT,
                Scope::Space,
                &["api", "detection_engine", "rules"],
            )
            .json(rule);

        if let Some(body) = request.json_body() {
            match (body.get("id"), body.get("rule_id")) {
                (Some(Value::String(id)), None) | (None, Some(Value::String(id)))
                    if !id.is_empty() => {}
                _ => {
                    return UpdateRule(request.invalid(
                        "rule replacement needs exactly one nonempty id or rule_id".into(),
                    ));
                }
            }
        }
        UpdateRule(request)
    }

    /// Changes only the fields set on the returned builder. The selector is
    /// sent in the body and protected by checked setters. Deliberate overrides
    /// use [`PatchRule::unchecked_field`] or a replacement raw request body.
    pub fn patch_rule(&self, rule: RuleSelector<'_>) -> PatchRule<'a> {
        let (key, value) = rule.pair();
        PatchRule(
            self.0
                .request(
                    Method::PATCH,
                    Scope::Space,
                    &["api", "detection_engine", "rules"],
                )
                .nonempty(key, value)
                .field(key, value),
        )
    }

    pub fn delete_rule(&self, rule: RuleSelector<'_>) -> DeleteRule<'a> {
        DeleteRule(
            self.0
                .request(
                    Method::DELETE,
                    Scope::Space,
                    &["api", "detection_engine", "rules"],
                )
                .selector(rule.pair()),
        )
    }

    /// Exports rules as NDJSON. Without [`ExportRules::rule_ids`], every rule is exported.
    pub fn export_rules(&self) -> ExportRules<'a> {
        ExportRules(self.0.request(
            Method::POST,
            Scope::Space,
            &["api", "detection_engine", "rules", "_export"],
        ))
    }

    /// Searches the space's detection alerts with Elasticsearch query DSL.
    /// Without [`SearchAlerts::query`], every alert matches.
    pub fn search_alerts(&self) -> SearchAlerts<'a> {
        SearchAlerts(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "detection_engine", "signals", "search"],
                )
                .json(&Map::new()),
        )
    }

    /// Sets the workflow status of alerts, given the `_id` of each alert hit
    /// from [`Self::search_alerts`]. An empty ID list fails before HTTP.
    ///
    /// Kibana updates the alerts with an Elasticsearch update by query, so the
    /// response counts what changed. IDs that match no alert are not an error;
    /// compare [`AlertStatusUpdate::updated`] with the number of IDs sent.
    pub fn set_alert_status<I, S>(&self, status: AlertStatus, ids: I) -> SetAlertStatus<'a>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let ids: Vec<String> = ids.into_iter().map(Into::into).collect();
        let request = self
            .0
            .request(
                Method::POST,
                Scope::Space,
                &["api", "detection_engine", "signals", "status"],
            )
            .field("signal_ids", &ids)
            .field("status", status);
        SetAlertStatus(if ids.is_empty() {
            request.invalid("alert status update needs at least one alert ID".into())
        } else {
            request
        })
    }

    /// Imports an NDJSON export. Partial failures are reported with HTTP 200.
    pub fn import_rules(&self, ndjson: impl Into<Vec<u8>>) -> ImportRules<'a> {
        ImportRules(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "detection_engine", "rules", "_import"],
                )
                .file("rules.ndjson", "application/x-ndjson", ndjson.into()),
        )
    }
}

endpoint! {
    /// `GET /api/detection_engine/privileges`
    GetPrivileges => Value
}

endpoint! {
    /// `POST /api/detection_engine/index`
    CreateAlertsIndex => Value
}

endpoint! {
    /// `GET /api/detection_engine/rules/_find`
    FindRules => RulePage
}

impl FindRules<'_> {
    /// One-based page number.
    pub fn page(self, page: u32) -> Self {
        Self(self.0.positive_param("page", page))
    }

    pub fn per_page(self, per_page: u32) -> Self {
        Self(self.0.positive_param("per_page", per_page))
    }

    /// A KQL filter over rule attributes, for example `alert.attributes.enabled: true`
    /// or `alert.attributes.tags: "soc"`. A bare `tags` filter does not match.
    pub fn filter(self, filter: &str) -> Self {
        Self(self.0.param("filter", filter))
    }

    pub fn sort_field(self, field: &str) -> Self {
        Self(self.0.param("sort_field", field))
    }

    pub fn sort_order(self, order: SortOrder) -> Self {
        Self(self.0.param("sort_order", order.as_str()))
    }
}

endpoint! {
    /// `POST /api/detection_engine/signals/search`
    SearchAlerts => AlertSearch
}

impl SearchAlerts<'_> {
    /// Decode each search hit as `H`, without redefining the search envelope.
    /// Use [`AlertHit`] for typed documents or fields, or supply your own hit.
    ///
    /// ```no_run
    /// use crabana::security::AlertHit;
    ///
    /// #[derive(serde::Deserialize)]
    /// struct Source {
    ///     #[serde(rename = "@timestamp")]
    ///     timestamp: String,
    /// }
    ///
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let alerts = client.security().search_alerts()
    ///     .source(["@timestamp"])
    ///     .send_typed::<AlertHit<Source>>().await?;
    /// for hit in alerts.hits.hits {
    ///     if let Some(doc) = hit.source {
    ///         println!("{}: {}", hit.id, doc.timestamp);
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send_typed<H: DeserializeOwned>(self) -> Result<AlertSearch<H>> {
        self.send_with_aggregations().await
    }

    /// Like [`Self::send_typed`], but also decodes the `aggregations` object
    /// into a caller-defined type matching [`Self::aggs`].
    pub async fn send_with_aggregations<H: DeserializeOwned, A: DeserializeOwned>(
        self,
    ) -> Result<AlertSearch<H, A>> {
        self.send().await?.json_as().await
    }

    /// An Elasticsearch query, such as one built by [`crate::exceptions::query`].
    pub fn query(self, query: impl Serialize) -> Self {
        Self(self.0.field("query", query))
    }

    pub fn aggs(self, aggs: impl Serialize) -> Self {
        Self(self.0.field("aggs", aggs))
    }

    /// The number of alerts to return. Zero returns only the total and aggregations.
    pub fn size(self, size: u32) -> Self {
        Self(self.0.field("size", size))
    }

    /// Counts every match. Otherwise Elasticsearch stops counting at 10,000.
    pub fn track_total_hits(self, track: bool) -> Self {
        Self(self.0.field("track_total_hits", track))
    }

    /// Elasticsearch sort clauses.
    pub fn sort(self, sort: impl Serialize) -> Self {
        Self(self.0.field("sort", sort))
    }

    /// Source filtering: `false`, a field pattern, or a list of patterns.
    pub fn source(self, source: impl Serialize) -> Self {
        Self(self.0.field("_source", source))
    }

    /// Fields to return in each hit's `fields`.
    pub fn fields<I: IntoIterator<Item = S>, S: Into<String>>(self, fields: I) -> Self {
        let fields: Vec<String> = fields.into_iter().map(Into::into).collect();
        Self(self.0.field("fields", fields))
    }

    pub fn runtime_mappings(self, mappings: impl Serialize) -> Self {
        Self(self.0.field("runtime_mappings", mappings))
    }
}

endpoint! {
    /// `POST /api/detection_engine/signals/status`
    SetAlertStatus => AlertStatusUpdate
}

/// An alert's workflow status, `kibana.alert.workflow_status` in its document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertStatus {
    Open,
    Acknowledged,
    InProgress,
    Closed,
}

impl AlertStatus {
    /// The name Kibana uses, such as `in-progress`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::InProgress => "in-progress",
            Self::Closed => "closed",
        }
    }
}

impl fmt::Display for AlertStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// The Elasticsearch update-by-query summary Kibana returns for
/// [`Security::set_alert_status`] and the other alert updates.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct AlertStatusUpdate {
    /// Alerts that matched the IDs or query.
    pub total: u64,
    /// Alerts that were written, including ones that already had the values.
    pub updated: u64,
    #[serde(default)]
    pub version_conflicts: u64,
    /// Per-alert failures, as Elasticsearch reports them.
    #[serde(default)]
    pub failures: Vec<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A search hit. With `_source: false`, only requested `fields` are returned.
/// Unlike the mixture of dotted and nested keys in `_source`, `fields` uses
/// dotted names and arrays of values. A field can be absent on a threshold alert.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct AlertHit<S = Value, F = Map<String, Value>> {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(rename = "_index")]
    pub index: String,
    #[serde(rename = "_source", skip_serializing_if = "Option::is_none")]
    pub source: Option<S>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<F>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// An Elasticsearch search response over detection alerts. [`SearchAlerts::send_json`]
/// keeps raw JSON hits; [`SearchAlerts::send_typed`] decodes each as `H`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct AlertSearch<H = Value, A = Map<String, Value>> {
    pub hits: AlertHits<H>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregations: Option<A>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl<H, A> AlertSearch<H, A> {
    /// The number of matching alerts, or a lower bound when
    /// [`TotalHits::relation`] is `gte`. Zero when the total was not tracked.
    pub fn total(&self) -> u64 {
        self.hits.total.as_ref().map_or(0, |total| total.value)
    }
}

impl<H> AlertSearch<H> {
    /// One named aggregation, or `None` when the search did not request it.
    /// Indexing `aggregations` directly panics on a missing name.
    pub fn aggregation(&self, name: &str) -> Option<&Value> {
        self.aggregations.as_ref()?.get(name)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
#[serde(bound(deserialize = "H: Deserialize<'de>"))]
pub struct AlertHits<H = Value> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<TotalHits>,
    /// Each hit with its `_id`, `_index` and `_source` alert document.
    #[serde(default)]
    pub hits: Vec<H>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct TotalHits {
    pub value: u64,
    /// `eq` for an exact count, `gte` for a lower bound.
    pub relation: String,
}

endpoint! {
    /// `GET /api/detection_engine/rules`
    GetRule => DetectionRule
}

endpoint! {
    /// `POST /api/detection_engine/rules`
    CreateRule => DetectionRule
}

endpoint! {
    /// `PUT /api/detection_engine/rules`
    UpdateRule => DetectionRule
}

endpoint! {
    /// `PATCH /api/detection_engine/rules`
    PatchRule => DetectionRule
}

/// Fields [`PatchRule::field`] refuses: the selectors, and values with validated setters.
const RESERVED_PATCH_FIELDS: &[&str] = &[
    "id",
    "rule_id",
    "risk_score",
    "severity",
    "interval",
    "from",
];

impl PatchRule<'_> {
    pub fn name(self, name: &str) -> Self {
        Self(self.0.field("name", name))
    }

    pub fn description(self, description: &str) -> Self {
        Self(self.0.field("description", description))
    }

    pub fn enabled(self, enabled: bool) -> Self {
        Self(self.0.field("enabled", enabled))
    }

    pub fn query(self, query: &str) -> Self {
        Self(self.0.field("query", query))
    }

    pub fn severity(self, severity: Severity) -> Self {
        Self(self.0.field("severity", severity))
    }

    pub fn risk_score(self, score: RiskScore) -> Self {
        Self(self.0.field("risk_score", score))
    }

    pub fn tags<I: IntoIterator<Item = S>, S: Into<String>>(self, tags: I) -> Self {
        let tags: Vec<String> = tags.into_iter().map(Into::into).collect();
        Self(self.0.field("tags", tags))
    }

    /// Replaces every list association. An empty vector detaches all lists.
    pub fn exceptions_list(self, lists: Vec<ListReference>) -> Self {
        Self(self.0.field("exceptions_list", lists))
    }

    /// Changes how often the rule runs and how far back each run searches.
    pub fn schedule(self, schedule: RuleSchedule) -> Self {
        Self(
            self.0
                .field("interval", schedule.interval_value())
                .field("from", schedule.lookback_value()),
        )
    }

    /// Sets any other patchable rule field. The selectors `id` and `rule_id`,
    /// and `risk_score`, `severity`, `interval` and `from`, which have typed setters, fail
    /// with [`Error::InvalidRequest`]; use [`unchecked_field`](Self::unchecked_field)
    /// to send them anyway.
    /// Errors are returned by `send`, before HTTP, even if later setters replace
    /// the offending field.
    ///
    /// ```
    /// use crabana::{Error, Kibana, http::Transport, security::RuleSelector};
    ///
    /// # #[tokio::main]
    /// # async fn main() -> crabana::Result<()> {
    /// let client = Kibana::new(Transport::single_node("http://127.0.0.1:9")?);
    /// let patch = client.security().patch_rule(RuleSelector::RuleId("failed-logins"));
    /// let error = patch.field("rule_id", "another-rule").send().await.unwrap_err();
    /// assert!(matches!(error, Error::InvalidRequest(_))); // No request is sent.
    /// # Ok(())
    /// # }
    /// ```
    pub fn field(self, name: &str, value: impl Serialize) -> Self {
        if RESERVED_PATCH_FIELDS.contains(&name) {
            return Self(self.0.invalid(format!(
                "{name:?} is set by the selector or a typed setter; use unchecked_field to override it"
            )));
        }
        Self(self.0.field(name, value))
    }

    /// Sets any field without checks, including one that replaces the selector
    /// and changes which rule is patched.
    pub fn unchecked_field(self, name: &str, value: impl Serialize) -> Self {
        Self(self.0.field(name, value))
    }
}

endpoint! {
    /// `DELETE /api/detection_engine/rules`
    DeleteRule => DetectionRule
}

endpoint! {
    /// `POST /api/detection_engine/rules/_export`
    ExportRules => Raw
}

impl ExportRules<'_> {
    /// Exports only these stable `rule_id` values.
    pub fn rule_ids<I: IntoIterator<Item = S>, S: AsRef<str>>(self, rule_ids: I) -> Self {
        let objects: Vec<Value> = rule_ids
            .into_iter()
            .map(|id| serde_json::json!({ "rule_id": id.as_ref() }))
            .collect();
        Self(self.0.field("objects", objects))
    }

    /// Omits the trailing export summary line.
    pub fn exclude_export_details(self, exclude: bool) -> Self {
        Self(self.0.param("exclude_export_details", exclude))
    }

    pub fn file_name(self, name: &str) -> Self {
        Self(self.0.param("file_name", name))
    }
}

endpoint! {
    /// `POST /api/detection_engine/rules/_import`
    ImportRules => RuleImportResult
}

impl ImportRules<'_> {
    /// Replaces existing rules with the same `rule_id`.
    pub fn overwrite(self, overwrite: bool) -> Self {
        Self(self.0.param("overwrite", overwrite))
    }

    pub fn overwrite_exceptions(self, overwrite: bool) -> Self {
        Self(self.0.param("overwrite_exceptions", overwrite))
    }

    pub fn overwrite_action_connectors(self, overwrite: bool) -> Self {
        Self(self.0.param("overwrite_action_connectors", overwrite))
    }

    /// Imports referenced exception lists under new list IDs.
    pub fn as_new_list(self, enabled: bool) -> Self {
        Self(self.0.param("as_new_list", enabled))
    }
}

paginated!(FindRules => RulePage);
