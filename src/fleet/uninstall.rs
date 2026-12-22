//! Uninstall tokens, which protected agents require before they can be removed.
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Fleet, FleetPage, Item};
use crate::{
    Scope,
    http::Method,
    pagination::paginated,
    request::{endpoint, is_blank_query},
};

/// An uninstall token without its secret, from [`Fleet::find_uninstall_tokens`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct UninstallTokenInfo {
    /// Pass to [`Fleet::get_uninstall_token`] for the token itself.
    pub id: String,
    pub policy_id: String,
    #[serde(default)]
    pub policy_name: Option<String>,
    pub created_at: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// An agent policy's uninstall token. `Debug` output omits the token.
#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct UninstallToken {
    pub id: String,
    pub policy_id: String,
    #[serde(default)]
    pub policy_name: Option<String>,
    pub created_at: String,
    /// Passed to `elastic-agent uninstall --uninstall-token`.
    pub token: String,
}

impl fmt::Debug for UninstallToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UninstallToken")
            .field("id", &self.id)
            .field("policy_id", &self.policy_id)
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl<'a> Fleet<'a> {
    /// The latest uninstall token of each agent policy, without the secrets.
    /// Kibana leaves out managed and agentless policies, and returns tokens for
    /// at most 10,000 policies.
    pub fn find_uninstall_tokens(&self) -> FindUninstallTokens<'a> {
        FindUninstallTokens(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "fleet", "uninstall_tokens"],
        ))
    }

    /// One token with its secret. Anyone who has it can remove the policy's
    /// protected agents.
    pub fn get_uninstall_token(&self, id: &str) -> GetUninstallToken<'a> {
        GetUninstallToken(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "fleet", "uninstall_tokens", id],
        ))
    }
}

endpoint! {
    /// `GET /api/fleet/uninstall_tokens`
    FindUninstallTokens => FleetPage<UninstallTokenInfo>
}

impl FindUninstallTokens<'_> {
    /// One-based page number.
    pub fn page(self, page: u32) -> Self {
        Self(self.0.positive_param("page", page))
    }

    /// Kibana accepts 5 or more.
    pub fn per_page(self, per_page: u32) -> Self {
        Self(self.0.positive_param("perPage", per_page))
    }

    /// Only the policy with this ID. Kibana 8.19 and 9.0 also return policies
    /// whose ID contains it. Kibana rejects IDs longer than 50 characters here.
    /// It ignores a blank one and returns the tokens of every policy, and it
    /// drops spaces, so that `prod eu` finds the policy `prodeu`. An ID that is
    /// blank or contains white space therefore fails before HTTP.
    pub fn policy_id(self, id: &str) -> Self {
        let request = self.0.param("policyId", id);
        Self(if is_blank_query(id) || id.contains(char::is_whitespace) {
            request.invalid("policyId must not be blank or contain white space".into())
        } else {
            request
        })
    }
}

endpoint! {
    /// `GET /api/fleet/uninstall_tokens/{uninstallTokenId}`
    GetUninstallToken => Item<UninstallToken>
}

paginated!(FindUninstallTokens => FleetPage<UninstallTokenInfo>);
