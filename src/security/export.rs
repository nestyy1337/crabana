use std::fmt;

use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::ExportRules;
use crate::Result;

/// A bounded NDJSON download with the trailing Kibana summary decoded.
/// The rule and dependency lines are not deserialized or reformatted.
#[derive(Clone)]
#[non_exhaustive]
pub struct RuleExport {
    /// Original file, including the summary, suitable for archiving.
    pub ndjson: Bytes,
    pub summary: ExportSummary,
}

// Exports include rule queries, exception values and connector configuration.
impl fmt::Debug for RuleExport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleExport")
            .field("bytes", &self.ndjson.len())
            .field("exported_count", &self.summary.exported_count)
            .finish_non_exhaustive()
    }
}

/// Kibana can return HTTP 200 without exporting all requested rules.
#[derive(Clone, Debug, Deserialize)]
#[non_exhaustive]
pub struct ExportSummary {
    /// Total objects, including exceptions and connectors.
    pub exported_count: u64,
    pub exported_rules_count: u64,
    pub missing_rules: Vec<MissingRule>,
    #[serde(default)]
    pub exported_exception_list_count: u64,
    #[serde(default)]
    pub exported_exception_list_item_count: u64,
    #[serde(default)]
    pub exported_action_connector_count: u64,
    /// Includes details of missing exception lists and excluded connectors.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[non_exhaustive]
pub struct MissingRule {
    pub rule_id: String,
}

impl ExportRules<'_> {
    /// Requests the summary even if `exclude_export_details(true)` was set.
    /// Fails with [`crate::Error::Decode`] for a missing or malformed trailer.
    /// For exports above the transport limit, stream [`Self::send`] instead.
    ///
    /// ```no_run
    /// # async fn run(client: &crabana::Kibana) -> Result<(), Box<dyn std::error::Error>> {
    /// let export = client.security().export_rules()
    ///     .rule_ids(["failed-logins"]).send_export().await?;
    /// if let Some(missing) = export.summary.missing_rules.first() {
    ///     return Err(format!("missing rule: {}", missing.rule_id).into());
    /// }
    /// std::fs::write("rules.ndjson", export.ndjson)?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send_export(self) -> Result<RuleExport> {
        self.exclude_export_details(false)
            .send()
            .await?
            .decode(|ndjson| {
                let body = ndjson.trim_ascii_end();
                let trailer = body
                    .rsplit(|&byte| byte == b'\n')
                    .next()
                    .expect("split always yields a segment");
                let summary = serde_json::from_slice(trailer)?;
                Ok(RuleExport { ndjson, summary })
            })
            .await
    }
}
