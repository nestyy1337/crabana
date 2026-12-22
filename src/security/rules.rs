use serde::Serialize;
use serde_json::{Map, Value};

use super::{RiskScore, RuleSchedule, Severity};
use crate::{Error, Result, exceptions::ListReference};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryLanguage {
    Kuery,
    Lucene,
}

/// A tactic and its techniques in an attack framework.
#[derive(Clone, Debug, Serialize)]
pub struct Threat {
    pub framework: String,
    pub tactic: ThreatReference,
    pub technique: Vec<ThreatTechnique>,
}

/// A tactic, technique or subtechnique in a rule's threat mapping.
#[derive(Clone, Debug, Serialize)]
pub struct ThreatReference {
    pub id: String,
    pub name: String,
    pub reference: String,
}

/// A technique and any more specific subtechniques that apply.
#[derive(Clone, Debug, Serialize)]
pub struct ThreatTechnique {
    #[serde(flatten)]
    pub technique: ThreatReference,
    pub subtechnique: Vec<ThreatReference>,
}

impl Threat {
    /// Maps a MITRE ATT&CK tactic, constructing its reference URL from its ID.
    pub fn mitre(id: &str, name: &str) -> Self {
        Self {
            framework: "MITRE ATT&CK".into(),
            tactic: ThreatReference {
                id: id.into(),
                name: name.into(),
                reference: format!("https://attack.mitre.org/tactics/{id}/"),
            },
            technique: Vec::new(),
        }
    }

    /// Appends a MITRE ATT&CK technique to this tactic. For a subtechnique such
    /// as `T1110.001`, use [`Self::with_technique`].
    pub fn technique(self, id: &str, name: &str) -> Self {
        self.with_technique(ThreatTechnique::mitre(id, name))
    }

    /// Appends a technique with its subtechniques.
    ///
    /// ```
    /// use crabana::security::{Threat, ThreatTechnique};
    ///
    /// let brute_force = ThreatTechnique::mitre("T1110", "Brute Force")
    ///     .with_subtechnique("T1110.001", "Password Guessing");
    /// let threat = Threat::mitre("TA0006", "Credential Access").with_technique(brute_force);
    /// assert_eq!(
    ///     threat.technique[0].subtechnique[0].reference,
    ///     "https://attack.mitre.org/techniques/T1110/001/"
    /// );
    /// ```
    pub fn with_technique(mut self, technique: ThreatTechnique) -> Self {
        self.technique.push(technique);
        self
    }
}

impl ThreatTechnique {
    /// A MITRE ATT&CK technique, constructing its reference URL from its ID.
    pub fn mitre(id: &str, name: &str) -> Self {
        Self {
            technique: mitre_technique(id, name),
            subtechnique: Vec::new(),
        }
    }

    /// Appends a subtechnique, given its full ID such as `T1110.001`.
    pub fn with_subtechnique(mut self, id: &str, name: &str) -> Self {
        self.subtechnique.push(mitre_technique(id, name));
        self
    }
}

fn mitre_technique(id: &str, name: &str) -> ThreatReference {
    ThreatReference {
        id: id.into(),
        name: name.into(),
        // A subtechnique's page is below its technique: T1110.001 is T1110/001.
        reference: format!(
            "https://attack.mitre.org/techniques/{}/",
            id.replace('.', "/")
        ),
    }
}

/// The rule type and the settings specific to that type.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum RuleKind {
    Query,
    Eql,
    Threshold {
        threshold: Threshold,
    },
    NewTerms {
        new_terms_fields: Vec<String>,
        history_window_start: String,
    },
}

/// Alert when at least `value` events match within each group of `field` values.
#[derive(Clone, Debug, Serialize)]
pub struct Threshold {
    pub field: Vec<String>,
    pub value: u64,
}

/// A query, threshold, EQL or new terms rule. Rules start disabled unless explicitly enabled.
///
/// ```
/// use crabana::security::{QueryRule, Threat};
///
/// let failures = QueryRule::new("Login failures", "Per source", "event.outcome: failure")
///     .threshold(["source.ip"], 10)?
///     .rule_id("login-failures")
///     .threat([Threat::mitre("TA0006", "Credential Access").technique("T1110", "Brute Force")]);
/// let new_source = QueryRule::new("New login", "Per user", "event.outcome: success")
///     .new_terms(["user.name", "source.ip"], "now-7d")?;
/// let logins = QueryRule::eql("Logins", "Successful logins", r#"authentication where event.outcome == "success""#);
///
/// assert_eq!(failures.fields().interval, "5m");
/// assert_eq!(failures.stable_id(), Some("login-failures"));
/// assert_eq!(new_source.rule_type(), "new_terms");
/// assert_eq!(logins.rule_type(), "eql");
/// # Ok::<(), crabana::Error>(())
/// ```
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct QueryRule {
    fields: RuleFields,
}

/// The configured fields of a [`QueryRule`], including defaults used on the wire.
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct RuleFields {
    #[serde(flatten)]
    pub kind: RuleKind,
    pub name: String,
    pub description: String,
    pub query: String,
    pub language: &'static str,
    pub index: Vec<String>,
    pub severity: Severity,
    pub risk_score: RiskScore,
    pub enabled: bool,
    pub interval: String,
    pub from: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exceptions_list: Option<Vec<ListReference>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat: Option<Vec<Threat>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub references: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_signals: Option<std::num::NonZeroU32>,
    /// Fields set with [`QueryRule::field`].
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl QueryRule {
    /// A disabled KQL rule over `logs-*` with medium severity, on the default
    /// [`RuleSchedule`]: every 5 minutes, searching the last 6.
    ///
    /// ```
    /// use crabana::security::{QueryRule, RuleSchedule};
    /// use serde_json::to_value;
    /// use std::time::Duration;
    ///
    /// let rule = QueryRule::new("Failed logins", "Repeated failures", "event.outcome: failure")
    ///     .schedule(RuleSchedule::every(Duration::from_secs(600))?);
    /// let body = to_value(rule)?;
    /// assert_eq!(body["enabled"], false);
    /// assert_eq!(body["interval"], "10m");
    /// assert_eq!(body["from"], "now-11m");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        query: impl Into<String>,
    ) -> Self {
        Self {
            fields: RuleFields {
                kind: RuleKind::Query,
                name: name.into(),
                description: description.into(),
                query: query.into(),
                language: "kuery",
                index: vec!["logs-*".into()],
                severity: Severity::Medium,
                risk_score: RiskScore(47),
                enabled: false,
                interval: RuleSchedule::default().interval_value(),
                from: RuleSchedule::default().lookback_value(),
                tags: Vec::new(),
                rule_id: None,
                exceptions_list: None,
                threat: None,
                references: None,
                note: None,
                max_signals: None,
                extra: Map::new(),
            },
        }
    }

    /// An EQL rule. Both the rule type and the query language are fixed to `eql`.
    pub fn eql(
        name: impl Into<String>,
        description: impl Into<String>,
        query: impl Into<String>,
    ) -> Self {
        let mut rule = Self::new(name, description, query);
        rule.fields.kind = RuleKind::Eql;
        rule.fields.language = "eql";
        rule
    }

    /// Turns a KQL or Lucene query into a threshold rule. Specify up to five
    /// grouping fields, or an empty list to count all matching events.
    pub fn threshold(
        mut self,
        fields: impl IntoIterator<Item = impl Into<String>>,
        count: u64,
    ) -> Result<Self> {
        if !matches!(self.fields.kind, RuleKind::Query) {
            return Err(Error::InvalidRequest(format!(
                "cannot apply a threshold to a {} rule",
                self.rule_type()
            )));
        }
        if count == 0 {
            return Err(Error::InvalidRequest(
                "threshold count must be positive".into(),
            ));
        }

        let field: Vec<_> = fields.into_iter().map(Into::into).collect();
        if field.len() > 5 || field.iter().any(String::is_empty) {
            return Err(Error::InvalidRequest(
                "a threshold can group by up to five nonempty fields".into(),
            ));
        }

        self.fields.kind = RuleKind::Threshold {
            threshold: Threshold {
                field,
                value: count,
            },
        };
        Ok(self)
    }

    /// Turns a KQL or Lucene query into a new terms rule. The combination of
    /// one to three fields must be new since `history_window_start` (e.g. `now-7d`).
    pub fn new_terms(
        mut self,
        fields: impl IntoIterator<Item = impl Into<String>>,
        history_window_start: impl Into<String>,
    ) -> Result<Self> {
        if !matches!(self.fields.kind, RuleKind::Query) {
            return Err(Error::InvalidRequest(format!(
                "cannot apply new terms to a {} rule",
                self.rule_type()
            )));
        }
        let history_window_start = history_window_start.into();
        if history_window_start.is_empty() {
            return Err(Error::InvalidRequest(
                "history_window_start must not be empty".into(),
            ));
        }

        let new_terms_fields: Vec<_> = fields.into_iter().map(Into::into).collect();
        if !(1..=3).contains(&new_terms_fields.len())
            || new_terms_fields.iter().any(String::is_empty)
        {
            return Err(Error::InvalidRequest(
                "a new terms rule requires one to three nonempty fields".into(),
            ));
        }

        self.fields.kind = RuleKind::NewTerms {
            new_terms_fields,
            history_window_start,
        };
        Ok(self)
    }

    /// Selects KQL or Lucene for query, threshold and new terms rules. EQL
    /// rules always use EQL.
    pub fn language(mut self, language: QueryLanguage) -> Self {
        if !matches!(self.fields.kind, RuleKind::Eql) {
            self.fields.language = match language {
                QueryLanguage::Kuery => "kuery",
                QueryLanguage::Lucene => "lucene",
            };
        }
        self
    }

    /// Inspects the definition without serializing it or rebuilding its schedule.
    pub fn fields(&self) -> &RuleFields {
        &self.fields
    }

    /// The stable `rule_id`, if supplied.
    pub fn stable_id(&self) -> Option<&str> {
        self.fields.rule_id.as_deref()
    }

    /// The rule's `type` as sent to Kibana.
    pub fn rule_type(&self) -> &'static str {
        match self.fields.kind {
            RuleKind::Query => "query",
            RuleKind::Eql => "eql",
            RuleKind::Threshold { .. } => "threshold",
            RuleKind::NewTerms { .. } => "new_terms",
        }
    }

    pub fn index<I: IntoIterator<Item = S>, S: Into<String>>(mut self, patterns: I) -> Self {
        self.fields.index = patterns.into_iter().map(Into::into).collect();
        self
    }

    pub fn severity(mut self, severity: Severity) -> Self {
        self.fields.severity = severity;
        self
    }

    pub fn risk_score(mut self, score: RiskScore) -> Self {
        self.fields.risk_score = score;
        self
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.fields.enabled = enabled;
        self
    }

    /// Sets how often the rule runs and how far back each run searches.
    pub fn schedule(mut self, schedule: RuleSchedule) -> Self {
        self.fields.interval = schedule.interval_value();
        self.fields.from = schedule.lookback_value();
        self
    }

    /// Sets Kibana's `interval`, such as `15m`, and `from`, such as `now-20m`
    /// or other date math, directly. Keep `from` at least one interval back,
    /// or runs leave gaps; prefer [`schedule`](Self::schedule).
    pub fn custom_schedule(mut self, interval: impl Into<String>, from: impl Into<String>) -> Self {
        self.fields.interval = interval.into();
        self.fields.from = from.into();
        self
    }

    pub fn tags<I: IntoIterator<Item = S>, S: Into<String>>(mut self, tags: I) -> Self {
        self.fields.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    /// A stable identifier, generated by Kibana when omitted.
    pub fn rule_id(mut self, rule_id: impl Into<String>) -> Self {
        self.fields.rule_id = Some(rule_id.into());
        self
    }

    /// An explicit empty list is serialized as `[]`, not omitted.
    pub fn exceptions_list(mut self, lists: Vec<ListReference>) -> Self {
        self.fields.exceptions_list = Some(lists);
        self
    }

    pub fn threat(mut self, threats: impl IntoIterator<Item = Threat>) -> Self {
        self.fields.threat = Some(threats.into_iter().collect());
        self
    }

    pub fn references(mut self, references: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.fields.references = Some(references.into_iter().map(Into::into).collect());
        self
    }

    /// The investigation guide in Markdown.
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.fields.note = Some(note.into());
        self
    }

    /// Sets a field this type does not model, such as `actions` or
    /// `alert_suppression`. A field that the rule already sends, such as `name`,
    /// makes the request fail with [`Error::InvalidRequest`]. `rule_id` is
    /// refused here, because [`stable_id`](Self::stable_id) would not report it;
    /// use [`rule_id`](Self::rule_id).
    ///
    /// Kibana accepts `alert_suppression` with any license, but suppresses alerts
    /// only with a Platinum one.
    ///
    /// ```
    /// use crabana::security::QueryRule;
    /// use serde_json::{json, to_value};
    ///
    /// let rule = QueryRule::new("Failed logins", "Repeated failures", "event.outcome: failure")
    ///     .field("alert_suppression", json!({"group_by": ["host.name"]}))?;
    /// assert_eq!(to_value(&rule)?["alert_suppression"]["group_by"][0], "host.name");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn field(mut self, name: &str, value: impl Serialize) -> Result<Self> {
        if name == "rule_id" {
            return Err(Error::InvalidRequest(
                "rule field \"rule_id\" is reserved".into(),
            ));
        }
        let value = crate::http::to_json(&value)?;
        self.fields.extra.insert(name.to_owned(), value);
        Ok(self)
    }

    /// The maximum number of alerts to generate per run.
    pub fn max_signals(mut self, max: std::num::NonZeroU32) -> Self {
        self.fields.max_signals = Some(max);
        self
    }
}
