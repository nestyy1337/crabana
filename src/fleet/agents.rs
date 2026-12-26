//! Enrolled agents and the actions submitted to them.
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{Fleet, FleetPage, Item, Items};
use crate::{
    Request, Result, Scope,
    http::Method,
    pagination::{Paged, Remaining, paginated},
    request::{endpoint, is_blank_query},
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct Agent {
    pub id: String,
    #[serde(default)]
    pub policy_id: Option<String>,
    /// Last reported revision. During reassignment this can refer to the
    /// previous policy. Use [`Fleet::wait_for_agent_policy`] to check convergence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<u64>,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub local_metadata: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Agent {
    /// The host name the agent reports, `local_metadata.host.hostname`.
    pub fn host_name(&self) -> Option<&str> {
        self.local_metadata.pointer("/host/hostname")?.as_str()
    }

    /// The agent's version, `local_metadata.elastic.agent.version`.
    pub fn agent_version(&self) -> Option<&str> {
        self.local_metadata
            .pointer("/elastic/agent/version")?
            .as_str()
    }

    /// The agent's tags. Kibana omits `tags` until an agent is first tagged,
    /// so this is empty rather than `None` then.
    pub fn tag_list(&self) -> &[String] {
        self.tags.as_deref().unwrap_or_default()
    }
}

/// Counts from [`Fleet::agent_status`]. Older versions omit some categories.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct AgentStatusCounts {
    pub all: u64,
    pub active: u64,
    pub online: u64,
    pub offline: u64,
    pub updating: u64,
    pub error: u64,
    pub inactive: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unenrolled: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphaned: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uninstalled: Option<u64>,
    /// Includes deprecated counters such as `events` and `total`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The response to [`Fleet::agent_status`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(from = "StatusBody")]
#[non_exhaustive]
pub struct AgentStatusSummary {
    pub results: AgentStatusCounts,
}

// 8.19 publishes flat counts in OpenAPI, but its handler returns the same
// `results` envelope as 9.x. Decode either without inventing zero counts.
#[derive(Deserialize)]
#[serde(untagged)]
enum StatusBody {
    Wrapped { results: AgentStatusCounts },
    Flat(AgentStatusCounts),
}

impl From<StatusBody> for AgentStatusSummary {
    fn from(body: StatusBody) -> Self {
        let (StatusBody::Wrapped { results } | StatusBody::Flat(results)) = body;
        Self { results }
    }
}

/// An explicit ID set or a Fleet KQL query. A query can select many agents.
///
/// Kibana reads a blank query as every agent, so an unset variable could
/// unenroll a whole fleet. Bulk actions therefore refuse one with
/// [`Error::InvalidRequest`](crate::Error::InvalidRequest) before HTTP; use
/// [`all`](Self::all) to select every agent deliberately.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum AgentSelection {
    Ids(Vec<String>),
    Query(String),
}

impl AgentSelection {
    /// Every active agent visible in the client's space. Builders with
    /// `include_inactive` can add the inactive ones.
    pub fn all() -> Self {
        // Fleet rejects wildcard field names. Every enrolled agent has an
        // `active` flag, and testing for its presence leaves filtering to Fleet.
        Self::Query("active:*".into())
    }

    fn apply(self, request: Request<'_>) -> Request<'_> {
        let blank = matches!(&self, Self::Query(query) if is_blank_query(query));
        let request = request.field("agents", self);
        if blank {
            return request.invalid(
                "a blank agent query selects every agent; use AgentSelection::all() for that"
                    .into(),
            );
        }
        request
    }
}

/// Submission does not prove completion. Follow an action ID through
/// [`Fleet::agent_action_status`] or [`Fleet::wait_for_action`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum BulkActionResult {
    Action {
        #[serde(rename = "actionId")]
        action_id: String,
    },
    /// The number of selected agents. Eligibility is not checked for every agent.
    DryRun { count: u64 },
}

impl BulkActionResult {
    /// An action to track, or `None` if the request was a dry run.
    pub fn action_id(&self) -> Option<&str> {
        match self {
            Self::Action { action_id } => Some(action_id),
            Self::DryRun { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[non_exhaustive]
pub enum DiagnosticMetric {
    #[serde(rename = "CPU")]
    Cpu,
}

impl<'a> Fleet<'a> {
    /// One page of agents. Kibana refuses a page whose number times size is
    /// above 10,000.
    ///
    /// When the last page would be refused, the streams, such as
    /// [`FindAgents::items`], ask for the first page again and read the rest
    /// through a cursor over a point-in-time snapshot. This needs Kibana 9.1 or
    /// later; on older versions the stream fails at the limit, so narrow the
    /// query with [`FindAgents::kuery`]. While reading through a cursor:
    ///
    /// - No more than five minutes may pass between two pages.
    /// - Kibana computes `status` anew for each page. An agent that stops
    ///   matching before its page is read is left out. This also happens without
    ///   a `status` filter, because Kibana leaves out inactive agents unless
    ///   [`FindAgents::show_inactive`] is set.
    /// - Keep the default sort. Kibana fails with HTTP 400 at an agent without a
    ///   value for the sort field, such as `last_checkin` on one that never
    ///   checked in.
    pub fn find_agents(&self) -> FindAgents<'a> {
        FindAgents(
            self.0
                .request(Method::GET, Scope::Space, &["api", "fleet", "agents"]),
        )
    }

    pub fn get_agent(&self, id: &str) -> GetAgent<'a> {
        GetAgent(
            self.0
                .request(Method::GET, Scope::Space, &["api", "fleet", "agents", id]),
        )
    }

    /// Agent counts by status.
    ///
    /// ```no_run
    /// # async fn counts(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let counts = client.fleet().agent_status().policy_id("linux").send_json().await?.results;
    /// println!("{} of {} online", counts.online, counts.all);
    /// # Ok(())
    /// # }
    /// ```
    pub fn agent_status(&self) -> AgentStatus<'a> {
        AgentStatus(
            self.0
                .request(Method::GET, Scope::Space, &["api", "fleet", "agent_status"]),
        )
    }

    /// The single-agent endpoint returns an empty object, not an action ID.
    /// Use [`Self::reassign_agent_action`] to track progress.
    pub fn reassign_agent(&self, id: &str, policy_id: &str) -> ReassignAgent<'a> {
        ReassignAgent(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "fleet", "agents", id, "reassign"],
                )
                .nonempty("policy_id", policy_id)
                .field("policy_id", policy_id),
        )
    }

    /// Submits one ID to the bulk endpoint so Fleet returns a trackable
    /// action. Fleet rejects agents already assigned to the destination.
    /// See [`Self::wait_for_success`] for an example.
    pub fn reassign_agent_action(&self, id: &str, policy_id: &str) -> BulkReassignAgents<'a> {
        let selection = AgentSelection::Ids(vec![id.to_owned()]);
        let request = self.bulk_reassign_agents(selection, policy_id);
        BulkReassignAgents(request.0.nonempty("agent_id", id))
    }

    pub fn unenroll_agent(&self, id: &str) -> UnenrollAgent<'a> {
        UnenrollAgent(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "fleet", "agents", id, "unenroll"],
                )
                .json(&json!({})),
        )
    }

    /// Changes only the fields set on the returned builder. For several agents,
    /// or to add a tag to the existing ones, use [`Self::bulk_update_agent_tags`].
    pub fn update_agent(&self, id: &str) -> UpdateAgent<'a> {
        UpdateAgent(
            self.0
                .request(Method::PUT, Scope::Space, &["api", "fleet", "agents", id])
                .json(&json!({})),
        )
    }

    /// Hides an agent from Fleet by marking its record inactive. This neither
    /// tells the agent nor revokes its API keys, so use it for a host that is
    /// gone, and [`Self::unenroll_agent`] for one that still runs.
    pub fn delete_agent(&self, id: &str) -> DeleteAgent<'a> {
        DeleteAgent(self.0.request(
            Method::DELETE,
            Scope::Space,
            &["api", "fleet", "agents", id],
        ))
    }

    /// The tags in use by active agents, up to 10,000.
    pub fn agent_tags(&self) -> AgentTags<'a> {
        AgentTags(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "fleet", "agents", "tags"],
        ))
    }

    /// Schedules an upgrade; the acknowledgment is not proof of completion.
    /// Container agents cannot perform Fleet-managed binary upgrades.
    ///
    /// Kibana can list the versions agents can upgrade to. The route is missing
    /// from Kibana 8.19's OpenAPI document, so it has no named builder while 8.19
    /// is supported; send it with [`Kibana::request`](crate::Kibana::request):
    ///
    /// ```no_run
    /// use crabana::{Scope, fleet::Items, http::Method};
    ///
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let route = ["api", "fleet", "agents", "available_versions"];
    /// let versions: Items<String> = client.request(Method::GET, Scope::Space, &route).send_json().await?;
    /// # let _ = versions;
    /// # Ok(())
    /// # }
    /// ```
    pub fn upgrade_agent(&self, id: &str, version: &str) -> UpgradeAgent<'a> {
        UpgradeAgent(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "fleet", "agents", id, "upgrade"],
                )
                .nonempty("version", version)
                .field("version", version),
        )
    }

    /// Correlate the returned action ID with [`list_agent_uploads`](Self::list_agent_uploads)
    /// or [`wait_for_upload`](Self::wait_for_upload).
    pub fn request_agent_diagnostics(&self, id: &str) -> RequestAgentDiagnostics<'a> {
        RequestAgentDiagnostics(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "fleet", "agents", id, "request_diagnostics"],
                )
                .json(&json!({})),
        )
    }

    pub fn bulk_reassign_agents(
        &self,
        agents: AgentSelection,
        policy_id: &str,
    ) -> BulkReassignAgents<'a> {
        BulkReassignAgents(
            agents
                .apply(self.0.request(
                    Method::POST,
                    Scope::Space,
                    &["api", "fleet", "agents", "bulk_reassign"],
                ))
                .nonempty("policy_id", policy_id)
                .field("policy_id", policy_id),
        )
    }

    pub fn bulk_unenroll_agents(&self, agents: AgentSelection) -> BulkUnenrollAgents<'a> {
        BulkUnenrollAgents(agents.apply(self.0.request(
            Method::POST,
            Scope::Space,
            &["api", "fleet", "agents", "bulk_unenroll"],
        )))
    }

    pub fn bulk_update_agent_tags(&self, agents: AgentSelection) -> BulkUpdateAgentTags<'a> {
        BulkUpdateAgentTags(agents.apply(self.0.request(
            Method::POST,
            Scope::Space,
            &["api", "fleet", "agents", "bulk_update_agent_tags"],
        )))
    }

    pub fn bulk_upgrade_agents(
        &self,
        agents: AgentSelection,
        version: &str,
    ) -> BulkUpgradeAgents<'a> {
        BulkUpgradeAgents(
            agents
                .apply(self.0.request(
                    Method::POST,
                    Scope::Space,
                    &["api", "fleet", "agents", "bulk_upgrade"],
                ))
                .nonempty("version", version)
                .field("version", version),
        )
    }

    pub fn bulk_request_agent_diagnostics(
        &self,
        agents: AgentSelection,
    ) -> BulkRequestAgentDiagnostics<'a> {
        BulkRequestAgentDiagnostics(agents.apply(self.0.request(
            Method::POST,
            Scope::Space,
            &["api", "fleet", "agents", "bulk_request_diagnostics"],
        )))
    }
}

macro_rules! bulk_setters {
    ($($name:ident),*) => {$(
        impl $name<'_> {
            /// Returns the number of selected agents instead of creating an action.
            /// Kibana 9.3 and later; earlier versions reject the field.
            pub fn dry_run(self, dry_run: bool) -> Self {
                Self(self.0.field("dryRun", dry_run))
            }

            /// How many agents Kibana processes per batch for query selections.
            /// Kibana 9.0 and later; 8.19 accepts it only for tag updates and
            /// diagnostics requests.
            pub fn batch_size(self, size: u32) -> Self {
                Self(self.0.field("batchSize", size))
            }
        }
    )*};
}

macro_rules! include_inactive_setter {
    ($($name:ident),*) => {$(
        impl $name<'_> {
            /// Also selects inactive agents matched by a query.
            pub fn include_inactive(self, include: bool) -> Self {
                Self(self.0.field("includeInactive", include))
            }
        }
    )*};
}

macro_rules! upgrade_setters {
    ($($name:ident),*) => {$(
        impl $name<'_> {
            /// Upgrades even when Fleet considers the agent ineligible.
            pub fn force(self, force: bool) -> Self {
                Self(self.0.field("force", force))
            }

            /// Downloads agent binaries from this URI instead of the default source.
            pub fn source_uri(self, uri: &str) -> Self {
                Self(self.0.field("source_uri", uri))
            }

            pub fn skip_rate_limit_check(self, skip: bool) -> Self {
                Self(self.0.field("skipRateLimitCheck", skip))
            }
        }
    )*};
}

macro_rules! diagnostics_setters {
    ($($name:ident),*) => {$(
        impl $name<'_> {
            pub fn additional_metrics(self, metrics: Vec<DiagnosticMetric>) -> Self {
                Self(self.0.field("additional_metrics", metrics))
            }
        }
    )*};
}

endpoint! {
    /// `GET /api/fleet/agents`
    FindAgents => FleetPage<Agent>
}

impl FindAgents<'_> {
    /// Includes inactive agents. Kibana still leaves out unenrolled ones unless
    /// the query names them, as `status:*` does:
    ///
    /// ```no_run
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let every_agent = client.fleet().find_agents().show_inactive(true).kuery("status:*");
    /// # every_agent.send().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn show_inactive(self, show: bool) -> Self {
        Self(self.0.param("showInactive", show))
    }
}

endpoint! {
    /// `GET /api/fleet/agents/{agentId}`
    GetAgent => Item<Agent>
}

endpoint! {
    /// `GET /api/fleet/agent_status`
    AgentStatus => AgentStatusSummary
}

impl AgentStatus<'_> {
    pub fn policy_id(self, id: &str) -> Self {
        Self(self.0.param("policyId", id))
    }

    pub fn kuery(self, kuery: &str) -> Self {
        Self(self.0.param("kuery", kuery))
    }
}

endpoint! {
    /// `POST /api/fleet/agents/{agentId}/reassign`
    ReassignAgent => Value
}

endpoint! {
    /// `PUT /api/fleet/agents/{agentId}`
    UpdateAgent => Item<Agent>
}

impl UpdateAgent<'_> {
    /// Replaces every tag. An empty list removes them all. Kibana 9.1 and later
    /// accept up to 10.
    pub fn tags<I: IntoIterator<Item = S>, S: Into<String>>(self, tags: I) -> Self {
        let tags: Vec<String> = tags.into_iter().map(Into::into).collect();
        Self(self.0.field("tags", tags))
    }

    /// Adds metadata of your own to the agent's record. Keys that are left out
    /// keep their values; set one to null to clear it.
    pub fn user_provided_metadata(self, metadata: Map<String, Value>) -> Self {
        Self(self.0.field("user_provided_metadata", metadata))
    }
}

endpoint! {
    /// `DELETE /api/fleet/agents/{agentId}`
    DeleteAgent => Value
}

endpoint! {
    /// `GET /api/fleet/agents/tags`
    AgentTags => Items<String>
}

impl AgentTags<'_> {
    /// Only tags of agents matching this KQL filter.
    pub fn kuery(self, kuery: &str) -> Self {
        Self(self.0.param("kuery", kuery))
    }

    /// Also includes tags that only inactive agents have.
    pub fn show_inactive(self, show: bool) -> Self {
        Self(self.0.param("showInactive", show))
    }
}

endpoint! {
    /// `POST /api/fleet/agents/{agentId}/unenroll`
    UnenrollAgent => Value
}

impl UnenrollAgent<'_> {
    /// Skips Kibana's checks, such as the one that refuses to unenroll an agent
    /// from a managed policy. The agent is still told to unenroll and stays
    /// active until it acknowledges; use [`revoke`](Self::revoke) to remove it
    /// immediately.
    pub fn force(self, force: bool) -> Self {
        Self(self.0.field("force", force))
    }

    /// Marks the agent unenrolled immediately, without waiting for it to
    /// acknowledge, and revokes its API keys.
    ///
    /// The agent's key for a remote Elasticsearch output usually stays valid.
    /// Kibana does not revoke it, and Fleet Server does so only if the agent
    /// checks in within about 15 minutes, while its revoked access key is still
    /// cached. Revoke that key on the remote cluster yourself.
    pub fn revoke(self, revoke: bool) -> Self {
        Self(self.0.field("revoke", revoke))
    }
}

endpoint! {
    /// `POST /api/fleet/agents/{agentId}/upgrade`
    UpgradeAgent => Value
}

endpoint! {
    /// `POST /api/fleet/agents/{agentId}/request_diagnostics`
    RequestAgentDiagnostics => BulkActionResult
}

endpoint! {
    /// `POST /api/fleet/agents/bulk_reassign`
    BulkReassignAgents => BulkActionResult
}

endpoint! {
    /// `POST /api/fleet/agents/bulk_unenroll`
    BulkUnenrollAgents => BulkActionResult
}

impl BulkUnenrollAgents<'_> {
    /// Skips Kibana's checks, such as the one that refuses to unenroll agents
    /// from a managed policy. Agents are still told to unenroll and stay active
    /// until they acknowledge; use [`revoke`](Self::revoke) to remove them
    /// immediately.
    pub fn force(self, force: bool) -> Self {
        Self(self.0.field("force", force))
    }

    /// Marks the agents unenrolled immediately, without waiting for them to
    /// acknowledge, and revokes their API keys, except those for remote
    /// Elasticsearch outputs: see [`UnenrollAgent::revoke`].
    pub fn revoke(self, revoke: bool) -> Self {
        Self(self.0.field("revoke", revoke))
    }
}

endpoint! {
    /// `POST /api/fleet/agents/bulk_update_agent_tags`
    BulkUpdateAgentTags => BulkActionResult
}

impl BulkUpdateAgentTags<'_> {
    pub fn add_tags<I: IntoIterator<Item = S>, S: Into<String>>(self, tags: I) -> Self {
        let tags: Vec<String> = tags.into_iter().map(Into::into).collect();
        Self(self.0.field("tagsToAdd", tags))
    }

    pub fn remove_tags<I: IntoIterator<Item = S>, S: Into<String>>(self, tags: I) -> Self {
        let tags: Vec<String> = tags.into_iter().map(Into::into).collect();
        Self(self.0.field("tagsToRemove", tags))
    }
}

endpoint! {
    /// `POST /api/fleet/agents/bulk_upgrade`
    BulkUpgradeAgents => BulkActionResult
}

impl BulkUpgradeAgents<'_> {
    /// An ISO 8601 time at which the rollout starts.
    pub fn start_time(self, time: &str) -> Self {
        Self(self.0.field("start_time", time))
    }

    /// Spreads upgrades over this many seconds.
    pub fn rollout_duration_seconds(self, seconds: u64) -> Self {
        Self(self.0.field("rollout_duration_seconds", seconds))
    }
}

endpoint! {
    /// `POST /api/fleet/agents/bulk_request_diagnostics`
    BulkRequestAgentDiagnostics => BulkActionResult
}

page_setters!(FindAgents);
sort_setters!(FindAgents);
bulk_setters!(
    BulkReassignAgents,
    BulkUnenrollAgents,
    BulkUpdateAgentTags,
    BulkUpgradeAgents,
    BulkRequestAgentDiagnostics
);
include_inactive_setter!(
    BulkReassignAgents,
    BulkUnenrollAgents,
    BulkUpdateAgentTags,
    BulkUpgradeAgents
);
upgrade_setters!(UpgradeAgent, BulkUpgradeAgents);
diagnostics_setters!(RequestAgentDiagnostics, BulkRequestAgentDiagnostics);
paginated!(@streams FindAgents => FleetPage<Agent>);

/// Kibana refuses an offset page whose number times size is above this, even
/// when fewer agents remain.
const OFFSET_LIMIT: u64 = 10_000;

/// How long Elasticsearch keeps the snapshot between two pages. A caller that
/// takes longer over one page gets an error for the next.
const SNAPSHOT_KEEP_ALIVE: &str = "5m";

impl<'a> Paged<'a> for FindAgents<'a> {
    type Page = FleetPage<Agent>;

    /// Reads by offset unless the first page shows that offsets cannot reach the
    /// last one, then starts again on a point-in-time snapshot. Kibana 8.19 and
    /// 9.0 have no snapshots and reject the parameters. They also never return
    /// a cursor, so they keep offsets and fail at the limit.
    fn fetch(self, page: u32) -> BoxFuture<'a, Result<Self::Page>> {
        Box::pin(async move {
            if self.0.has_param("pitId") {
                let mut result = self.send_json().await?;
                // Kibana does not number snapshot pages.
                result.page = page;
                return Ok(result);
            }

            let result = self.clone().page(page).send_json().await?;
            let per_page = u64::from(result.per_page.max(1));
            let last_page_end = result.total.div_ceil(per_page) * per_page;
            if page > 1 || last_page_end <= OFFSET_LIMIT || result.next_search_after.is_none() {
                return Ok(result);
            }

            let snapshot = self
                .0
                .param("page", page)
                .param("openPit", true)
                .param("pitKeepAlive", SNAPSHOT_KEEP_ALIVE);
            Self(snapshot).send_json().await
        })
    }

    fn after(self, previous: &Self::Page) -> Self {
        // Kibana returns both with every page that has agents, or neither for offsets.
        let (Some(snapshot), Some(cursor)) = (&previous.pit, &previous.next_search_after) else {
            return self;
        };
        Self(
            self.0
                .without_param("page")
                .param("pitKeepAlive", SNAPSHOT_KEEP_ALIVE)
                .param("pitId", snapshot)
                .param("searchAfter", cursor),
        )
    }

    fn remaining(&self, page: &Self::Page, seen: u64) -> Remaining {
        if page.pit.is_none() {
            return Remaining::by_total(page, seen);
        }
        // Agents start and stop matching while the snapshot is read, before and
        // after the cursor, so the total does not show the end.
        if page.items.len() as u64 >= u64::from(page.per_page) {
            Remaining::Unknown
        } else {
            Remaining::None
        }
    }
}
