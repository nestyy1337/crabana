//! Package policies: an integration's configuration, assigned to agent policies.
use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{Fleet, FleetPage, Item};
use crate::{
    Request, Result, Scope,
    http::{ExtraFields, Method},
    pagination::paginated,
    request::endpoint,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PackageRef {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

impl PackageRef {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            title: None,
        }
    }
}

/// A package policy in Fleet's full (legacy) format by default. [`NewPackagePolicy`]
/// uses the simplified format for writes, but the response includes full inputs
/// so it can be edited without fetching it again.
///
/// `Debug` output omits inputs, variables and other fields, which can hold credentials.
#[derive(Clone, Deserialize, Serialize)]
#[non_exhaustive]
pub struct PackagePolicy<I = Vec<Value>> {
    pub id: String,
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Configuration revision, distinct from the opaque concurrency [`version`](Self::version).
    pub revision: u64,
    pub package: PackageRef,
    #[serde(default)]
    pub policy_ids: Vec<String>,
    /// Full inputs are an array. [`SimplifiedPackagePolicy`] uses input names as keys instead.
    pub inputs: I,
    /// Package-level variables.
    #[serde(default)]
    pub vars: Option<Value>,
    /// Opaque concurrency token, sent back by [`PackagePolicy::edit`]. Kibana
    /// does not enforce it on updates; see [`PackagePolicyEdit`].
    #[serde(default)]
    pub version: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Compact response requested by [`GetPackagePolicy::simplified`].
/// It omits information needed to round-trip a full policy edit.
///
/// ```compile_fail,E0599
/// # use crabana::fleet::SimplifiedPackagePolicy;
/// # fn rename(policy: &SimplifiedPackagePolicy) {
/// // Only a full policy has the inputs needed for an edit.
/// let _ = policy.edit();
/// # }
/// ```
pub type SimplifiedPackagePolicy = PackagePolicy<BTreeMap<String, Value>>;

impl PackagePolicy {
    /// A replacement for this policy in the full format. It keeps the current
    /// inputs, variables, assignments and output until changed, and is bound to
    /// the policy's ID and concurrency token.
    /// Sending an edit requires a nonempty version token; construction does not
    /// check it. Response-only `compiled_input` fields are removed from the inputs.
    ///
    /// Once an Enterprise license has ended, Kibana rejects an edit that sends an
    /// output of the policy's own with HTTP 400. On Kibana 9, remove `output_id`
    /// from [`extra`](Self::extra) before the edit, and the policy keeps its
    /// output. On 8.19 it then loses it.
    ///
    /// ```
    /// use crabana::fleet::PackagePolicy;
    /// use serde_json::{from_value, json, to_value};
    ///
    /// let policy: PackagePolicy = from_value(json!({
    ///     "id": "integration-a", "name": "system-1", "namespace": "default",
    ///     "revision": 2, "version": "opaque-token", "policy_ids": ["policy-a"],
    ///     "package": {"name": "system", "version": "2.24.0"},
    ///     "inputs": [{"type": "logfile", "enabled": true, "streams": [],
    ///                 "compiled_input": {"type": "logfile"}}]
    /// }))?;
    /// let body = to_value(policy.edit().name("SOC system"))?;
    /// assert_eq!(body["version"], "opaque-token");
    /// assert_eq!(body["policy_ids"], json!(["policy-a"]));
    /// assert_eq!(body["inputs"][0]["enabled"], true);
    /// assert!(body["inputs"][0].get("compiled_input").is_none());
    /// assert!(body.get("id").is_none()); // The edit binds the URL's ID instead.
    /// # Ok::<(), serde_json::Error>(())
    /// ```
    pub fn edit(&self) -> PackagePolicyEdit {
        PackagePolicyEdit {
            id: self.id.clone(),
            name: self.name.clone(),
            namespace: self.namespace.clone(),
            description: self.description.clone(),
            enabled: self.enabled,
            package: self.package.clone(),
            policy_ids: self.policy_ids.clone(),
            output_id: self
                .extra
                .get("output_id")
                .filter(|id| !id.is_null())
                .cloned(),
            inputs: editable_inputs(self.inputs.clone()),
            vars: self.vars.clone(),
            version: self.version.clone(),
        }
    }
}

fn editable_inputs(mut inputs: Vec<Value>) -> Vec<Value> {
    for input in &mut inputs {
        if let Some(input) = input.as_object_mut() {
            input.remove("compiled_input");
        }
    }
    inputs
}

impl<I> fmt::Debug for PackagePolicy<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackagePolicy")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("namespace", &self.namespace)
            .field("enabled", &self.enabled)
            .field("revision", &self.revision)
            .field("package", &self.package)
            .field("policy_ids", &self.policy_ids)
            .finish_non_exhaustive()
    }
}

/// Changes to a retrieved package policy, created by [`PackagePolicy::edit`]
/// and sent with [`Fleet::update_package_policy`] in the full format.
///
/// The edit carries the policy's `version` token, but Kibana does not check it:
/// 9.5.5 applied updates sent with a stale token and with a made-up one, with
/// HTTP 200 (checked live). An edit can therefore overwrite a change made since
/// the policy was read. When that matters, read the policy again just before
/// sending and compare its `version` with the one the edit was made from; the
/// check narrows the window but cannot close it. `Debug` output omits inputs
/// and variables.
#[derive(Clone, Serialize)]
pub struct PackagePolicyEdit {
    #[serde(skip)]
    id: String,
    name: String,
    namespace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    package: PackageRef,
    policy_ids: Vec<String>,
    /// Kibana 8.19 clears an output that is left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    output_id: Option<Value>,
    inputs: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vars: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
}

impl PackagePolicyEdit {
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = namespace.into();
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }

    /// Replaces the agent policies the package policy is assigned to.
    pub fn policy_ids<I: IntoIterator<Item = S>, S: Into<String>>(mut self, ids: I) -> Self {
        self.policy_ids = ids.into_iter().map(Into::into).collect();
        self
    }

    /// Replaces the inputs with a full-format array, typically a modified copy
    /// of [`PackagePolicy::inputs`].
    pub fn inputs(mut self, inputs: Vec<Value>) -> Self {
        self.inputs = editable_inputs(inputs);
        self
    }

    /// Replaces the package-level variables in the full format.
    pub fn vars(mut self, vars: Value) -> Self {
        self.vars = Some(vars);
        self
    }
}

impl fmt::Debug for PackagePolicyEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackagePolicyEdit")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("namespace", &self.namespace)
            .field("policy_ids", &self.policy_ids)
            .finish_non_exhaustive()
    }
}

/// A replacement for [`Fleet::update_package_policy`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum PackagePolicyUpdate<'p> {
    /// A retrieved policy with changes, in the full format. Created from a
    /// [`PackagePolicyEdit`].
    Edit(&'p PackagePolicyEdit),
    /// A new simplified definition for policy `id`, from
    /// [`NewPackagePolicy::replacing`]. Inputs it does not configure revert to
    /// package defaults, and it carries no concurrency token.
    Replace {
        id: &'p str,
        policy: &'p NewPackagePolicy,
    },
}

impl<'p> From<&'p PackagePolicyEdit> for PackagePolicyUpdate<'p> {
    fn from(edit: &'p PackagePolicyEdit) -> Self {
        Self::Edit(edit)
    }
}

/// Lists variable names without values, which can be credentials.
struct VarNames<'v>(&'v BTreeMap<String, Value>);

impl fmt::Debug for VarNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

/// One input in Fleet's simplified package-policy format. Input, stream and
/// variable names depend on the package. `Debug` output omits variable values.
#[derive(Clone, Default, Serialize)]
pub struct PolicyInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    vars: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    streams: BTreeMap<String, PolicyStream>,
}

impl PolicyInput {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }

    pub fn var(mut self, name: impl Into<String>, value: Value) -> Self {
        self.vars.insert(name.into(), value);
        self
    }

    pub fn stream(mut self, name: impl Into<String>, stream: PolicyStream) -> Self {
        self.streams.insert(name.into(), stream);
        self
    }
}

impl fmt::Debug for PolicyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyInput")
            .field("enabled", &self.enabled)
            .field("vars", &VarNames(&self.vars))
            .field("streams", &self.streams)
            .finish()
    }
}

/// A stream within a [`PolicyInput`]. `Debug` output omits variable values.
#[derive(Clone, Default, Serialize)]
pub struct PolicyStream {
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    vars: BTreeMap<String, Value>,
}

impl PolicyStream {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }

    pub fn var(mut self, name: impl Into<String>, value: Value) -> Self {
        self.vars.insert(name.into(), value);
        self
    }
}

impl fmt::Debug for PolicyStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyStream")
            .field("enabled", &self.enabled)
            .field("vars", &VarNames(&self.vars))
            .finish()
    }
}

/// A package policy in the simplified format, for [`Fleet::create_package_policy`]
/// and, through [`replacing`](Self::replacing), [`Fleet::update_package_policy`].
/// Unset inputs use package defaults. `Debug` output shows only the names of
/// variables and of the fields set with [`field`](Self::field), whose values can
/// be credentials.
#[derive(Clone, Serialize)]
pub struct NewPackagePolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    name: String,
    namespace: String,
    policy_ids: Vec<String>,
    package: PackageRef,
    inputs: BTreeMap<String, PolicyInput>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    vars: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(flatten)]
    extra: ExtraFields,
}

impl fmt::Debug for NewPackagePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPackagePolicy")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("namespace", &self.namespace)
            .field("policy_ids", &self.policy_ids)
            .field("package", &self.package)
            .field("inputs", &self.inputs)
            .field("vars", &VarNames(&self.vars))
            .field("description", &self.description)
            .field("extra", &self.extra)
            .finish()
    }
}

impl NewPackagePolicy {
    pub fn new(name: impl Into<String>, namespace: impl Into<String>, package: PackageRef) -> Self {
        Self {
            id: None,
            name: name.into(),
            namespace: namespace.into(),
            policy_ids: Vec::new(),
            package,
            inputs: BTreeMap::new(),
            vars: BTreeMap::new(),
            description: None,
            extra: ExtraFields::default(),
        }
    }

    /// Selects the package policy's own ID, not the agent policy it belongs
    /// to. If omitted on creation, Fleet generates an ID.
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Assigns the package policy to an agent policy. Repeat for several policies.
    pub fn policy_id(mut self, id: impl Into<String>) -> Self {
        self.policy_ids.push(id.into());
        self
    }

    /// Sets a package-level variable, such as the URL and token that all inputs
    /// of an integration share.
    pub fn var(mut self, name: impl Into<String>, value: Value) -> Self {
        self.vars.insert(name.into(), value);
        self
    }

    /// Sets a field this type does not model, such as `output_id`, which needs an
    /// Enterprise license, or `additional_datastreams_permissions`, which needs
    /// Kibana 9.1. A field that the policy already sends, such as `name`, makes
    /// the request fail with
    /// [`Error::InvalidRequest`](crate::Error::InvalidRequest). For what an update
    /// does with a field that is left out, see [`replacing`](Self::replacing).
    pub fn field(mut self, name: &str, value: impl Serialize) -> Result<Self> {
        self.extra.set(name, value)?;
        Ok(self)
    }

    /// Configures an input by name, such as `system-logfile`.
    pub fn input(mut self, name: impl Into<String>, input: PolicyInput) -> Self {
        self.inputs.insert(name.into(), input);
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Replaces package policy `id` with this definition. To change a retrieved
    /// policy, prefer [`PackagePolicy::edit`], which keeps its inputs, variables,
    /// agent policies and output, and leaves it disabled if it is.
    ///
    /// - Inputs and variables this definition does not set revert to package
    ///   defaults, except where the policy locks them, which can also make the
    ///   update fail. A description that is left out is kept.
    /// - The policy belongs only to the agent policies set with
    ///   [`policy_id`](Self::policy_id). Always set one: without any, Kibana
    ///   removes the policy from all of them with an Enterprise license or an
    ///   active trial, and fails with other licenses.
    /// - A disabled policy is enabled again.
    /// - Kibana keeps `additional_datastreams_permissions` when it is left out.
    ///   Clear it with an empty list, because null leaves the permissions in
    ///   place without an error.
    /// - Kibana keeps `output_id` when it is left out, except on 8.19, which
    ///   clears it. Clear it with null.
    ///
    /// An explicit [`Self::id`] must match the replacement ID.
    pub fn replacing<'p>(&'p self, id: &'p str) -> PackagePolicyUpdate<'p> {
        PackagePolicyUpdate::Replace { id, policy: self }
    }
}

/// The outcome for one policy of [`Fleet::upgrade_package_policies`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub struct PackagePolicyUpgrade {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub success: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// What [`Fleet::preview_package_policy_upgrade`] would change in one policy.
///
/// `Debug` output omits the policies, whose variables can hold credentials.
#[derive(Clone, Deserialize, Serialize)]
#[non_exhaustive]
pub struct PackagePolicyUpgradePreview {
    #[serde(default)]
    pub name: Option<String>,
    /// The current configuration does not fit the new version, for example
    /// because it lacks a new required variable. The upgrade would fail.
    #[serde(rename = "hasErrors")]
    pub has_errors: bool,
    /// The policy now and as proposed. The proposed one can have `errors`.
    #[serde(default)]
    pub diff: Vec<Value>,
    /// Fields such as `agent_diff`, and `statusCode` and `body` for a policy
    /// that could not be compared.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl fmt::Debug for PackagePolicyUpgradePreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackagePolicyUpgradePreview")
            .field("name", &self.name)
            .field("has_errors", &self.has_errors)
            .finish_non_exhaustive()
    }
}

impl<'a> Fleet<'a> {
    pub fn find_package_policies(&self) -> FindPackagePolicies<'a> {
        FindPackagePolicies(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "fleet", "package_policies"],
        ))
    }

    pub fn get_package_policy(&self, id: &str) -> GetPackagePolicy<'a> {
        GetPackagePolicy(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "fleet", "package_policies", id],
        ))
    }

    /// Creates a package policy from a [`NewPackagePolicy`] or equivalent JSON
    /// in the simplified format. Requests the full response for subsequent edits.
    ///
    /// ```no_run
    /// # async fn create(client: &crabana::Kibana) -> crabana::Result<()> {
    /// use crabana::fleet::{NewAgentPolicy, NewPackagePolicy, PackageRef};
    ///
    /// let fleet = client.fleet();
    /// let policy = NewAgentPolicy::new("Linux", "default").id("linux");
    /// fleet.create_agent_policy(&policy).sys_monitoring(false).send().await?;
    ///
    /// let system = NewPackagePolicy::new("system-1", "default", PackageRef::new("system", "2.24.0"))
    ///     .id("linux-system")
    ///     .policy_id("linux");
    /// let created = fleet.create_package_policy(&system).send_json().await?.item;
    /// let edit = created.edit().description("Linux hosts");
    /// fleet.update_package_policy(&edit).send().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn create_package_policy<B: Serialize + ?Sized>(
        &self,
        policy: &B,
    ) -> CreatePackagePolicy<'a> {
        CreatePackagePolicy(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "fleet", "package_policies"],
                )
                .param("format", "legacy")
                .json(policy),
        )
    }

    /// Replaces a package policy, either with a [`PackagePolicyEdit`] of a
    /// retrieved policy, sent in the full format with its concurrency token, or
    /// with a simplified definition from [`NewPackagePolicy::replacing`].
    /// Edits with a missing/empty concurrency token fail locally with
    /// [`crate::Error::InvalidRequest`]. Kibana itself does not
    /// reject stale tokens, so this is not a conflict check; see [`PackagePolicyEdit`].
    pub fn update_package_policy<'p>(
        &self,
        update: impl Into<PackagePolicyUpdate<'p>>,
    ) -> UpdatePackagePolicy<'a> {
        let update = update.into();
        let id = match update {
            PackagePolicyUpdate::Edit(edit) => edit.id.as_str(),
            PackagePolicyUpdate::Replace { id, .. } => id,
        };
        let request = self.0.request(
            Method::PUT,
            Scope::Space,
            &["api", "fleet", "package_policies", id],
        );
        UpdatePackagePolicy(match update {
            PackagePolicyUpdate::Edit(edit) => request
                .nonempty("version", edit.version.as_deref().unwrap_or_default())
                .json(edit),
            PackagePolicyUpdate::Replace { policy, .. } => request
                .param("format", "legacy")
                .json(policy)
                .check_body_id(id, false),
        })
    }

    /// Upgrades package policies to the installed version of their package.
    /// Install that version first with [`Self::install_package`]. An empty ID
    /// list fails before HTTP.
    ///
    /// If one policy fails, Kibana answers with that policy's error alone, such
    /// as HTTP 404 for an unknown ID, even though others may have been upgraded.
    /// [`Self::preview_package_policy_upgrade`] finds conflicts first.
    pub fn upgrade_package_policies<I, S>(&self, ids: I) -> UpgradePackagePolicies<'a>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        UpgradePackagePolicies(policy_ids(
            self.0.request(
                Method::POST,
                Scope::Space,
                &["api", "fleet", "package_policies", "upgrade"],
            ),
            ids,
        ))
    }

    /// Compares each package policy with its form after an upgrade to the
    /// installed version of its package, without changing it. Kibana documents a
    /// `packageVersion` option but ignores it. An unknown ID fails the whole
    /// request with HTTP 404, and an empty ID list fails before HTTP.
    pub fn preview_package_policy_upgrade<I, S>(&self, ids: I) -> PreviewPackagePolicyUpgrade<'a>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        PreviewPackagePolicyUpgrade(policy_ids(
            self.0.request(
                Method::POST,
                Scope::Space,
                &["api", "fleet", "package_policies", "upgrade", "dryrun"],
            ),
            ids,
        ))
    }

    pub fn delete_package_policy(&self, id: &str) -> DeletePackagePolicy<'a> {
        DeletePackagePolicy(self.0.request(
            Method::DELETE,
            Scope::Space,
            &["api", "fleet", "package_policies", id],
        ))
    }
}

fn policy_ids<I, S>(request: Request<'_>, ids: I) -> Request<'_>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let ids: Vec<String> = ids.into_iter().map(Into::into).collect();
    if ids.is_empty() {
        return request.invalid("an upgrade needs at least one package policy ID".into());
    }
    request.field("packagePolicyIds", ids)
}

endpoint! {
    /// `GET /api/fleet/package_policies`
    FindPackagePolicies => FleetPage<PackagePolicy>
}

endpoint! {
    /// `GET /api/fleet/package_policies/{packagePolicyId}`
    GetPackagePolicy => Item<PackagePolicy>
}

impl<'a> GetPackagePolicy<'a> {
    /// Requests inputs keyed by name, without the full configuration needed by
    /// [`PackagePolicy::edit`]. Omit this call to get an editable policy.
    pub fn simplified(self) -> GetSimplifiedPackagePolicy<'a> {
        GetSimplifiedPackagePolicy(self.0.param("format", "simplified"))
    }
}

endpoint! {
    /// `GET /api/fleet/package_policies/{packagePolicyId}?format=simplified`
    GetSimplifiedPackagePolicy => Item<SimplifiedPackagePolicy>
}

endpoint! {
    /// `POST /api/fleet/package_policies`
    CreatePackagePolicy => Item<PackagePolicy>
}

endpoint! {
    /// `PUT /api/fleet/package_policies/{packagePolicyId}`
    UpdatePackagePolicy => Item<PackagePolicy>
}

endpoint! {
    /// `POST /api/fleet/package_policies/upgrade`
    UpgradePackagePolicies => Vec<PackagePolicyUpgrade>
}

endpoint! {
    /// `POST /api/fleet/package_policies/upgrade/dryrun`
    PreviewPackagePolicyUpgrade => Vec<PackagePolicyUpgradePreview>
}

endpoint! {
    /// `DELETE /api/fleet/package_policies/{packagePolicyId}`
    DeletePackagePolicy => Value
}

impl DeletePackagePolicy<'_> {
    /// Deletes even when the package policy is managed.
    pub fn force(self, force: bool) -> Self {
        Self(self.0.param("force", force))
    }
}

page_setters!(FindPackagePolicies);
sort_setters!(FindPackagePolicies);
paginated!(FindPackagePolicies => FleetPage<PackagePolicy>);
