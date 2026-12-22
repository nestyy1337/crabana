//! Rule previews, tags and Elastic's prebuilt rules.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::Security;
use crate::{Scope, http::Method, request::endpoint};

/// The outcome of [`Security::preview_rule`]. A preview that ran can still
/// have logged errors.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RulePreviewResult {
    /// One entry per simulated run. Kibana stops after a failed run, so there
    /// can be fewer than requested.
    pub logs: Vec<RulePreviewLog>,
    /// Marks the preview's alerts as `kibana.alert.rule.uuid`.
    #[serde(rename = "previewId", default)]
    pub preview_id: Option<String>,
    /// Kibana stopped the preview because it took too long.
    #[serde(rename = "isAborted", default)]
    pub aborted: Option<bool>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RulePreviewLog {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    /// How long the run took, in milliseconds.
    pub duration: u64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// What [`Security::install_prebuilt_rules`] added or updated.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct PrebuiltInstall {
    pub rules_installed: u64,
    /// Rules that were outdated. Kibana also counts those it failed to update.
    pub rules_updated: u64,
    pub timelines_installed: u64,
    pub timelines_updated: u64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Counts from [`Security::prebuilt_rules_status`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct PrebuiltRuleCounts {
    /// Rules that did not come from Elastic.
    pub rules_custom_installed: u64,
    pub rules_installed: u64,
    pub rules_not_installed: u64,
    /// Installed rules with a newer version available.
    pub rules_not_updated: u64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl<'a> Security<'a> {
    /// Runs a rule over past data without saving it, to see what it would have
    /// logged. `rule` is a [`QueryRule`](super::QueryRule) or any definition
    /// accepted by [`Self::create_rule`].
    ///
    /// The preview simulates `runs` consecutive runs on the rule's schedule,
    /// the last one ending at `end`, an ISO 8601 time. Check
    /// [`RulePreviewLog::errors`] of each: a failed run does not fail the
    /// request.
    ///
    /// Kibana writes the resulting alerts to the Elasticsearch index
    /// `.preview.alerts-security.alerts-{space}`, which this client cannot
    /// read. A long preview can outlast the default timeout; raise it with
    /// [`request_timeout`](PreviewRule::request_timeout).
    pub fn preview_rule<B: Serialize + ?Sized>(
        &self,
        rule: &B,
        runs: u32,
        end: &str,
    ) -> PreviewRule<'a> {
        let request = self
            .0
            .request(
                Method::POST,
                Scope::Space,
                &["api", "detection_engine", "rules", "preview"],
            )
            .json(rule);
        PreviewRule(if runs == 0 {
            request.invalid("a rule preview needs at least one run".into())
        } else {
            request
                .field("invocationCount", runs)
                .field("timeframeEnd", end)
        })
    }

    /// The tags used by the space's rules, up to 65,536.
    pub fn rule_tags(&self) -> RuleTags<'a> {
        RuleTags(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "detection_engine", "tags"],
        ))
    }

    /// Installs Elastic's prebuilt rules and Timelines that are missing and
    /// updates outdated ones. New rules start disabled. If a rule cannot be
    /// installed, the call fails, but the others stay installed. It is safe to
    /// repeat.
    ///
    /// Updating a rule discards changes made to it, such as an edited query. It
    /// keeps the enabled state, actions and exception lists.
    /// [`Self::prebuilt_rules_status`] does not rule this out, because
    /// installation can first download a newer package with more updates. Export
    /// customized rules before calling this.
    ///
    /// The rules come from the `security_detection_engine` package, which
    /// Kibana downloads from the package registry if it is not installed. The
    /// first call can outlast the default timeout; raise it with
    /// [`request_timeout`](InstallPrebuiltRules::request_timeout).
    pub fn install_prebuilt_rules(&self) -> InstallPrebuiltRules<'a> {
        InstallPrebuiltRules(self.0.request(
            Method::PUT,
            Scope::Space,
            &["api", "detection_engine", "rules", "prepackaged"],
        ))
    }

    /// How many prebuilt rules are installed, missing and outdated.
    pub fn prebuilt_rules_status(&self) -> PrebuiltRulesStatus<'a> {
        PrebuiltRulesStatus(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "detection_engine", "rules", "prepackaged", "_status"],
        ))
    }
}

endpoint! {
    /// `POST /api/detection_engine/rules/preview`
    PreviewRule => RulePreviewResult
}

endpoint! {
    /// `GET /api/detection_engine/tags`
    RuleTags => Vec<String>
}

endpoint! {
    /// `PUT /api/detection_engine/rules/prepackaged`
    InstallPrebuiltRules => PrebuiltInstall
}

endpoint! {
    /// `GET /api/detection_engine/rules/prepackaged/_status`
    PrebuiltRulesStatus => PrebuiltRuleCounts
}
