//! Kibana role administration. Role routes are global even on a scoped client.
use std::{borrow::Cow, collections::BTreeMap};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{Kibana, Scope, http::Method, request::endpoint};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KibanaPrivilege {
    pub spaces: Vec<String>,
    #[serde(default)]
    pub base: Vec<String>,
    #[serde(default)]
    pub feature: BTreeMap<String, Vec<String>>,
}

impl KibanaPrivilege {
    /// Grants base privileges such as `read` or `all` in the given spaces.
    pub fn new(spaces: Vec<String>, base: Vec<String>) -> Self {
        Self {
            spaces,
            base,
            feature: BTreeMap::new(),
        }
    }

    /// Grants feature privileges, such as `read` on `siemV2`, in these spaces.
    /// Check IDs against the [`Feature`] list: Kibana accepts unknown ones.
    ///
    /// ```
    /// use crabana::roles::KibanaPrivilege;
    ///
    /// let privilege = KibanaPrivilege::new(vec!["red".into()], vec![])
    ///     .grant("siemV2", ["read"])
    ///     .grant("securitySolutionCasesV2", ["all"]);
    /// assert_eq!(privilege.feature["siemV2"], ["read"]);
    /// ```
    pub fn grant<I, S>(mut self, feature: impl Into<String>, privileges: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.feature.insert(
            feature.into(),
            privileges.into_iter().map(Into::into).collect(),
        );
        self
    }
}

/// Elasticsearch grants in a Kibana role. An empty set grants no access.
///
/// ```
/// use crabana::roles::{ElasticsearchPrivileges, IndexPrivilege, RoleDefinition};
///
/// let mut grants = ElasticsearchPrivileges::default();
/// grants.indices.push(IndexPrivilege::new(["logs-acme-*"], ["read"]));
/// let role = RoleDefinition::new(grants, vec![]);
/// assert!(role.elasticsearch.cluster.is_empty());
/// ```
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ElasticsearchPrivileges {
    pub cluster: Vec<String>,
    pub indices: Vec<IndexPrivilege>,
    pub run_as: Vec<String>,
    /// Other grants such as `remote_indices` are retained on update.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One set of privileges on a group of Elasticsearch indices.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct IndexPrivilege {
    pub names: Vec<String>,
    pub privileges: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_restricted_indices: Option<bool>,
    /// Preserve document and field restrictions when editing a retrieved role.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl IndexPrivilege {
    pub fn new(
        names: impl IntoIterator<Item = impl Into<String>>,
        privileges: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            names: names.into_iter().map(Into::into).collect(),
            privileges: privileges.into_iter().map(Into::into).collect(),
            allow_restricted_indices: None,
            extra: Map::new(),
        }
    }
}

/// Writable role privileges and metadata for [`Roles::put`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RoleDefinition {
    /// Elasticsearch cluster, index and run-as privileges, as in the Elasticsearch role API.
    pub elasticsearch: ElasticsearchPrivileges,
    #[serde(default)]
    pub kibana: Vec<KibanaPrivilege>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Map<String, Value>>,
}

impl RoleDefinition {
    pub fn new(elasticsearch: ElasticsearchPrivileges, kibana: Vec<KibanaPrivilege>) -> Self {
        Self {
            elasticsearch,
            kibana,
            description: None,
            metadata: None,
        }
    }
}

/// A role returned by Kibana, including read-only metadata.
/// Submit its [`definition`](Self::definition) to [`Roles::put`], with its name
/// as the path argument, to avoid resubmitting response-only fields.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Role {
    pub name: String,
    #[serde(flatten)]
    pub definition: RoleDefinition,
    /// Read-only fields such as `transient_metadata`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Copy, Debug)]
pub struct Roles<'a>(pub(crate) &'a Kibana);

impl<'a> Roles<'a> {
    pub fn list(&self) -> ListRoles<'a> {
        ListRoles(
            self.0
                .request(Method::GET, Scope::Global, &["api", "security", "role"]),
        )
    }

    pub fn get(&self, name: &str) -> GetRole<'a> {
        GetRole(self.0.request(
            Method::GET,
            Scope::Global,
            &["api", "security", "role", name],
        ))
    }

    /// Creates or replaces a role from a [`RoleDefinition`] or equivalent JSON.
    pub fn put<B: Serialize + ?Sized>(&self, name: &str, role: &B) -> PutRole<'a> {
        PutRole(
            self.0
                .request(
                    Method::PUT,
                    Scope::Global,
                    &["api", "security", "role", name],
                )
                .json(role),
        )
    }

    pub fn delete(&self, name: &str) -> DeleteRole<'a> {
        DeleteRole(self.0.request(
            Method::DELETE,
            Scope::Global,
            &["api", "security", "role", name],
        ))
    }
}

endpoint! {
    /// `GET /api/security/role`
    ListRoles => Vec<Role>
}

endpoint! {
    /// `GET /api/security/role/{name}`
    GetRole => Role
}

endpoint! {
    /// `PUT /api/security/role/{name}`
    PutRole => Empty
}

impl PutRole<'_> {
    /// Fails with HTTP 409 instead of replacing an existing role.
    pub fn create_only(self, enabled: bool) -> Self {
        Self(self.0.param("createOnly", enabled))
    }
}

endpoint! {
    /// `DELETE /api/security/role/{name}`
    DeleteRole => Empty
}

/// A Kibana feature from `GET /api/features`, the IDs that
/// [`KibanaPrivilege::feature`] grants refer to. Kibana accepts unknown
/// feature IDs in a role and silently grants nothing for them, so check role
/// definitions against this list.
///
/// The route is missing from Kibana 8.19's OpenAPI document, so it has no named
/// builder while 8.19 is supported; send it with [`Kibana::request`]:
///
/// ```no_run
/// use crabana::{Scope, http::Method, roles::Feature};
///
/// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
/// let features: Vec<Feature> = client
///     .request(Method::GET, Scope::Global, &["api", "features"])
///     .send_json()
///     .await?;
/// # let _ = features;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Feature {
    /// The key used in [`KibanaPrivilege::feature`].
    pub id: String,
    pub name: String,
    /// Feature privileges, usually `all` and `read`, as Kibana describes them.
    /// `None` for features that only use base privileges.
    #[serde(default)]
    pub privileges: Option<Map<String, Value>>,
    /// Fields such as `category`, `app`, `catalogue` and `subFeatures`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Feature {
    /// Names recognized by the feature: base privileges, their `minimal_*`
    /// forms and sub-feature IDs. This does not check the license or the
    /// user's effective permissions.
    pub fn privilege_names(&self) -> impl Iterator<Item = Cow<'_, str>> {
        let base = self.privileges.iter().flat_map(Map::keys);
        let minimal = base
            .clone()
            .map(|name| Cow::Owned(format!("minimal_{name}")));

        let sub_features = self
            .extra
            .get("subFeatures")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(|feature| feature["privilegeGroups"].as_array().into_iter().flatten())
            .flat_map(|group| group["privileges"].as_array().into_iter().flatten())
            .filter_map(|privilege| privilege["id"].as_str());

        base.map(|name| Cow::Borrowed(name.as_str()))
            .chain(minimal)
            .chain(sub_features.map(Cow::Borrowed))
    }
}
