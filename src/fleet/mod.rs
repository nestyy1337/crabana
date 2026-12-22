//! Agent policies, integration packages, package policies, and enrolled agents.
//!
//! Installing a package changes assets; assigning a package policy changes agent
//! configuration. Agent actions are asynchronous: a submitted action ID is not
//! proof of completion, so follow it through [`Fleet::agent_action_status`] or
//! [`Fleet::wait_for_action`].
//!
//! Package policies have two formats. [`NewPackagePolicy`] builds Fleet's
//! simplified format, keyed by input and stream name. A retrieved
//! [`PackagePolicy`] holds the full format; change it through
//! [`PackagePolicy::edit`] to keep its existing configuration. For read-only
//! access by input name, request [`GetPackagePolicy::simplified`].
//! Agent-policy edits use [`AgentPolicy::edit`] and [`Fleet::edit_agent_policy`]
//! to retain the inactivity timeout. Optional settings are changed only when
//! requested; [`AgentPolicyEdit::clear_data_output_id`] restores the default
//! output with JSON null.
//!
//! Outputs, Fleet Server hosts and download sources are shared by every space.
//! Changing one reaches the agents of every policy that uses it.
//!
//! Policy variables can hold credentials, so `Debug` output of package policies
//! and their inputs omits variable values.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{Kibana, Request, Scope, http::Method, request::endpoint};

/// Pagination and KQL filtering for Fleet collections, whose pages start at one.
macro_rules! page_setters {
    ($($name:ident),*) => {$(
        impl $name<'_> {
            /// One-based page number.
            pub fn page(self, page: u32) -> Self {
                Self(self.0.positive_param("page", page))
            }

            pub fn per_page(self, per_page: u32) -> Self {
                Self(self.0.positive_param("perPage", per_page))
            }

            /// A KQL filter over the collection's fields.
            ///
            /// Use `name:"linux"` for agent policies,
            /// `fleet-package-policies.name:"linux-system"` for package policies
            /// and `local_metadata.host.hostname:"web-01"` for agents.
            /// On Kibana 9.5.5 an unquoted or wildcard agent-policy name can
            /// silently match nothing without the `ingest-agent-policies.` prefix.
            pub fn kuery(self, kuery: &str) -> Self {
                Self(self.0.param("kuery", kuery))
            }
        }
    )*};
}

macro_rules! sort_setters {
    ($($name:ident),*) => {$(
        impl $name<'_> {
            pub fn sort_field(self, field: &str) -> Self {
                Self(self.0.param("sortField", field))
            }

            pub fn sort_order(self, order: $crate::SortOrder) -> Self {
                Self(self.0.param("sortOrder", order.as_str()))
            }
        }
    )*};
}

mod actions;
mod agent_policies;
mod agents;
mod enrollment;
mod hosts;
mod outputs;
mod package_policies;
mod packages;
mod uninstall;
mod wait;

pub use actions::{
    ActionStatus, AgentActionStatus, AgentActionStatuses, AgentUpload, CancelAgentAction,
    DownloadAgentFile, ListAgentUploads, UploadStatus,
};
pub use agent_policies::{
    AgentPolicy, AgentPolicyEdit, CopyAgentPolicy, CreateAgentPolicy, DeleteAgentPolicy,
    DownloadAgentPolicy, FindAgentPolicies, GetAgentPolicy, NewAgentPolicy, PackagePolicyRef,
    UpdateAgentPolicy,
};
pub use agents::{
    Agent, AgentSelection, AgentStatus, AgentStatusCounts, AgentStatusSummary, AgentTags,
    BulkActionResult, BulkReassignAgents, BulkRequestAgentDiagnostics, BulkUnenrollAgents,
    BulkUpdateAgentTags, BulkUpgradeAgents, DeleteAgent, DiagnosticMetric, FindAgents, GetAgent,
    ReassignAgent, RequestAgentDiagnostics, UnenrollAgent, UpdateAgent, UpgradeAgent,
};
pub use enrollment::{
    CreateEnrollmentKey, EnrollmentKey, FindEnrollmentKeys, GetEnrollmentKey, RevokeEnrollmentKey,
};
pub use hosts::{
    AgentDownloadSource, CreateAgentDownloadSource, CreateFleetServerHost,
    DeleteAgentDownloadSource, DeleteFleetServerHost, FleetServerHost, GetAgentDownloadSource,
    GetFleetServerHost, ListAgentDownloadSources, ListFleetServerHosts, NewAgentDownloadSource,
    NewFleetServerHost, UpdateAgentDownloadSource, UpdateFleetServerHost,
};
pub use outputs::{
    CreateOutput, DeleteOutput, GetOutput, GetOutputHealth, NewOutput, Output, OutputHealth,
    UpdateOutput,
};
pub use package_policies::{
    CreatePackagePolicy, DeletePackagePolicy, FindPackagePolicies, GetPackagePolicy,
    GetSimplifiedPackagePolicy, NewPackagePolicy, PackagePolicy, PackagePolicyEdit,
    PackagePolicyUpdate, PackagePolicyUpgrade, PackagePolicyUpgradePreview, PackageRef,
    PolicyInput, PolicyStream, PreviewPackagePolicyUpgrade, SimplifiedPackagePolicy,
    UpdatePackagePolicy, UpgradePackagePolicies,
};
pub use packages::{GetPackage, InstallPackage, ListPackages, Package, UninstallPackage};
pub use uninstall::{FindUninstallTokens, GetUninstallToken, UninstallToken, UninstallTokenInfo};
pub use wait::ActionWaitError;

/// Fleet wraps single resources in `{"item": ...}`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct Item<T> {
    pub item: T,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct Items<T> {
    pub items: Vec<T>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct FleetPage<T> {
    pub items: Vec<T>,
    pub page: u32,
    #[serde(rename = "perPage")]
    pub per_page: u32,
    pub total: u64,
    /// The snapshot an agent page was read from.
    #[serde(default, skip_serializing)]
    pub(crate) pit: Option<String>,
    /// The position after this page. Only agent pages carry one, from Kibana 9.1.
    #[serde(default, rename = "nextSearchAfter", skip_serializing)]
    pub(crate) next_search_after: Option<String>,
}

/// Sends a retrieved resource's secret references along with an update. Kibana
/// deletes stored secrets that an update does not mention.
fn keep_secrets<'a>(request: Request<'a>, retrieved: &Map<String, Value>) -> Request<'a> {
    match retrieved.get("secrets") {
        // Left out if empty, so that an empty object in the request always means
        // that the caller removes the secrets.
        Some(Value::Object(secrets)) if !secrets.is_empty() => request.field("secrets", secrets),
        _ => request,
    }
}

/// Sets a field of an update that sends stored secrets along, unless the update
/// then has the same credential in a plain field and in `secrets`. Given both,
/// Kibana fails or stores the two side by side. Dropping the reference here is
/// no way out: Kibana deletes that secret, but goes on referring to it if
/// another one remains. New `secrets` that leave one out are refused for the same
/// reason; only an empty object removes them cleanly.
fn set_field<'a>(request: Request<'a>, name: &str, value: impl Serialize) -> Request<'a> {
    let none = json!({});
    let stored = request.json_body().map(|body| body["secrets"].clone());
    let request = request.field(name, value);

    let secrets = request.json_body().map(|body| &body["secrets"]);
    if name == "secrets" && secrets != Some(&none) {
        if stored.as_ref() == Some(&none) {
            return request.invalid(
                "secrets cannot be removed and set in one update; set them in a second one".into(),
            );
        }
        if drops_secret(&stored.unwrap_or_default(), secrets.unwrap_or(&Value::Null)) {
            return request.invalid(
                "secrets must contain every stored secret; an empty object removes them all".into(),
            );
        }
    }

    let conflict = request.json_body().is_some_and(|body| match name {
        "secrets" => repeats_secret(&body["secrets"], body),
        _ => repeats_secret(&body["secrets"][name], &body[name]),
    });
    if conflict {
        request.invalid(format!(
            "setting {name} puts a credential both in a plain field and in secrets; \
             remove it from one before setting it in the other"
        ))
    } else {
        request
    }
}

/// Whether `new` leaves out a secret that `stored` has. A stored one is an object
/// with its `id`. Kibana reads an empty string as a missing secret.
fn drops_secret(stored: &Value, new: &Value) -> bool {
    match stored {
        Value::Null => false,
        Value::Object(nested) if !nested.contains_key("id") => nested
            .iter()
            .any(|(name, stored)| drops_secret(stored, &new[name])),
        _ => new.is_null() || new == "",
    }
}

/// Secrets are nested like the plain fields, as in `secrets.ssl.key`.
fn repeats_secret(stored: &Value, value: &Value) -> bool {
    match (stored, value) {
        (Value::Null, _) | (_, Value::Null) => false,
        // Kibana does not count an empty string as a credential.
        (_, Value::String(text)) => !text.is_empty(),
        (Value::Object(stored), Value::Object(fields)) => fields.iter().any(|(name, value)| {
            stored
                .get(name)
                .is_some_and(|stored| repeats_secret(stored, value))
        }),
        _ => true,
    }
}

/// The Fleet API. Endpoints are grouped by resource in private modules and
/// re-exported here.
#[derive(Clone, Copy, Debug)]
pub struct Fleet<'a>(pub(crate) &'a Kibana);

impl<'a> Fleet<'a> {
    /// Initializes Fleet in the current space. Safe to repeat.
    pub fn setup(&self) -> Setup<'a> {
        Setup(
            self.0
                .request(Method::POST, Scope::Space, &["api", "fleet", "setup"]),
        )
    }

    /// Decode the items as [`Output`] with
    /// `list_outputs().send().await?.json_as::<FleetPage<Output>>().await?`.
    pub fn list_outputs(&self) -> ListOutputs<'a> {
        ListOutputs(
            self.0
                .request(Method::GET, Scope::Space, &["api", "fleet", "outputs"]),
        )
    }
}

endpoint! {
    /// `POST /api/fleet/setup`
    Setup => Value
}

endpoint! {
    /// `GET /api/fleet/outputs`
    ListOutputs => Value
}
