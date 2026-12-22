//! Cases and their comments. Updates use optimistic concurrency through the
//! version of the case, or of the comment they change.
//!
//! Create a [`NewCase`], then build [`CasePatch`] values with the IDs and versions
//! from the latest read. The owner identifies the Kibana solution handling the
//! case; comments must use the same owner. [`NewCase::security`] and
//! [`SECURITY_OWNER`] select the Security solution.
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    Error, Kibana, Result, Scope, SortOrder,
    http::{ExtraFields, Method},
    pagination::paginated,
    request::endpoint,
    security::Severity,
};

/// The case owner used by the Security solution.
pub const SECURITY_OWNER: &str = "securitySolution";

/// A case returned by Kibana. Use its ID and current version to build a [`CasePatch`].
///
/// The two totals are right in the answers of [`Cases::get`] and [`Cases::find`].
/// Kibana counts differently in the answer to a change: after a comment, an alert
/// or a file is added, or a comment is edited, `total_comments` counts every
/// attachment, and after [`Cases::push`] `total_alerts` is zero as well. Read the
/// case again when the totals matter.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Case {
    pub id: String,
    /// Opaque concurrency token required by [`CasePatch`].
    pub version: String,
    pub title: String,
    pub description: String,
    pub owner: String,
    pub status: CaseStatus,
    pub severity: Severity,
    pub tags: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub updated_at: Option<String>,
    /// User comments only; alerts are counted by [`Self::total_alerts`].
    #[serde(rename = "totalComment", default)]
    pub total_comments: u64,
    /// Distinct alerts attached to the case.
    #[serde(rename = "totalAlerts", default)]
    pub total_alerts: u64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaseStatus {
    Open,
    InProgress,
    Closed,
}

impl CaseStatus {
    /// The name Kibana uses, such as `in-progress`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in-progress",
            Self::Closed => "closed",
        }
    }
}

impl fmt::Display for CaseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// A case definition for [`Cases::create`]. Cases have no external connector
/// and do not sync alert status unless configured. `Debug` output shows only the
/// names of the fields set with [`field`](Self::field).
#[derive(Clone, Debug, Serialize)]
pub struct NewCase {
    title: String,
    description: String,
    owner: String,
    severity: Severity,
    tags: Vec<String>,
    connector: Value,
    settings: CaseSettings,
    #[serde(flatten)]
    extra: ExtraFields,
}

#[derive(Clone, Debug, Serialize)]
struct CaseSettings {
    #[serde(rename = "syncAlerts")]
    sync_alerts: bool,
}

impl NewCase {
    pub fn new(
        title: impl Into<String>,
        description: impl Into<String>,
        owner: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            description: description.into(),
            owner: owner.into(),
            severity: Severity::Low,
            tags: Vec::new(),
            connector: json!({"id": "none", "name": "none", "type": ".none", "fields": null}),
            settings: CaseSettings { sync_alerts: false },
            extra: ExtraFields::default(),
        }
    }

    /// A low-severity case owned by the Security solution.
    pub fn security(title: impl Into<String>, description: impl Into<String>) -> Self {
        Self::new(title, description, SECURITY_OWNER)
    }

    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    pub fn tags<I: IntoIterator<Item = S>, S: Into<String>>(mut self, tags: I) -> Self {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    /// Keeps attached alert statuses in step with the case status.
    pub fn sync_alerts(mut self, enabled: bool) -> Self {
        self.settings.sync_alerts = enabled;
        self
    }

    /// An external incident connector as Kibana's `{id, name, type, fields}` object.
    pub fn connector(mut self, connector: Value) -> Self {
        self.connector = connector;
        self
    }

    /// Sets a field this type does not model, such as `category`, `customFields`
    /// or, with a Platinum license, `assignees`. A modeled field, such as `title`
    /// or `settings`, makes the request fail with [`Error::InvalidRequest`].
    pub fn field(mut self, name: &str, value: impl Serialize) -> Result<Self> {
        self.extra.set(name, value)?;
        Ok(self)
    }
}

/// Changes to one case. Only the fields set here are sent.
/// Unset fields retain their server values; an empty tag list removes all tags.
#[derive(Clone, Debug, Serialize)]
pub struct CasePatch {
    id: String,
    version: String,
    #[serde(flatten)]
    changes: Map<String, Value>,
}

impl CasePatch {
    /// `version` must come from the most recent read; stale versions fail with HTTP 409.
    pub fn new(id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            version: version.into(),
            changes: Map::new(),
        }
    }

    pub fn status(self, status: CaseStatus) -> Self {
        self.set("status", status.as_str().into())
    }

    pub fn title(self, title: impl Into<String>) -> Self {
        self.set("title", Value::String(title.into()))
    }

    pub fn description(self, description: impl Into<String>) -> Self {
        self.set("description", Value::String(description.into()))
    }

    pub fn severity(self, severity: Severity) -> Self {
        self.set("severity", severity.as_str().into())
    }

    pub fn tags<I: IntoIterator<Item = S>, S: Into<String>>(self, tags: I) -> Self {
        self.set(
            "tags",
            tags.into_iter().map(|t| Value::String(t.into())).collect(),
        )
    }

    /// Sets an additional patchable field. The case ID and concurrency version
    /// are reserved; supply them through [`Self::new`]. Those names, and a value
    /// in which an object repeats a key, fail with [`Error::InvalidRequest`].
    ///
    /// ```
    /// use crabana::{Error, cases::CasePatch};
    /// use serde_json::{json, to_value};
    ///
    /// let patch = CasePatch::new("case-a", "version-1");
    /// assert!(matches!(patch.clone().field("id", "case-b"), Err(Error::InvalidRequest(_))));
    /// assert!(matches!(patch.clone().field("version", "version-2"), Err(Error::InvalidRequest(_))));
    /// let body = to_value(patch.field("assignees", json!([]))?)?;
    /// assert_eq!(body["id"], "case-a");
    /// assert_eq!(body["version"], "version-1");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn field(self, name: &str, value: impl Serialize) -> Result<Self> {
        if matches!(name, "id" | "version") {
            return Err(Error::InvalidRequest(format!(
                "case patch field {name:?} is reserved"
            )));
        }
        Ok(self.set(name, crate::http::to_json(&value)?))
    }

    fn set(mut self, key: &str, value: Value) -> Self {
        self.changes.insert(key.into(), value);
        self
    }
}

/// A comment body for [`Cases::add_comment`] and [`Cases::update_comment`].
#[derive(Clone, Debug, Serialize)]
pub struct CaseComment {
    #[serde(rename = "type")]
    kind: &'static str,
    owner: String,
    comment: String,
}

impl CaseComment {
    /// A free-text comment. `owner` must match the case owner.
    pub fn user(owner: impl Into<String>, comment: impl Into<String>) -> Self {
        Self {
            kind: "user",
            owner: owner.into(),
            comment: comment.into(),
        }
    }
}

/// Detection alerts to attach with [`Cases::add_comment`].
///
/// Each alert is its `_id` and `_index` from [`crate::security::Security::search_alerts`].
/// Attaching an alert that is already on the case succeeds without adding it
/// twice. Kibana links the attachment to the rule named by [`Self::rule`]; without
/// it the case shows the alerts with no rule.
#[derive(Clone, Debug, Serialize)]
pub struct AlertAttachment {
    #[serde(rename = "type")]
    kind: &'static str,
    owner: String,
    #[serde(rename = "alertId")]
    alert_ids: Vec<String>,
    index: Vec<String>,
    rule: AlertRule,
}

/// Kibana requires the `rule` object on alert attachments, with null fields
/// when the rule is unknown.
#[derive(Clone, Debug, Default, Serialize)]
struct AlertRule {
    id: Option<String>,
    name: Option<String>,
}

impl AlertAttachment {
    /// `owner` must match the case owner; `alerts` are `(_id, _index)` pairs.
    pub fn new<I, A, X>(owner: impl Into<String>, alerts: I) -> Self
    where
        I: IntoIterator<Item = (A, X)>,
        A: Into<String>,
        X: Into<String>,
    {
        let (alert_ids, index) = alerts
            .into_iter()
            .map(|(id, index)| (id.into(), index.into()))
            .unzip();
        Self {
            kind: "alert",
            owner: owner.into(),
            alert_ids,
            index,
            rule: AlertRule::default(),
        }
    }

    /// The rule that raised the alerts: its saved-object `id`
    /// (`kibana.alert.rule.uuid`) and name.
    pub fn rule(mut self, id: impl Into<String>, name: impl Into<String>) -> Self {
        self.rule = AlertRule {
            id: Some(id.into()),
            name: Some(name.into()),
        };
        self
    }
}

/// An alert attached to a case, from [`Cases::alerts`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CaseAlert {
    /// The alert's `_id`.
    pub id: String,
    pub index: String,
    #[serde(default)]
    pub attached_at: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A case that contains an alert, from [`Cases::find_by_alert`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RelatedCase {
    pub id: String,
    pub title: String,
    /// Optional because Kibana documents only the ID and title up to 9.3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CaseStatus>,
    /// Fields such as `description`, `createdAt` and `totals`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CasePage {
    pub cases: Vec<Case>,
    pub page: u32,
    pub per_page: u32,
    pub total: u64,
    /// Status counts such as `count_open_cases`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CommentPage {
    /// User comments. Kibana leaves alert attachments out of this route even
    /// when the case has them; list those with [`Cases::alerts`].
    pub comments: Vec<Value>,
    pub page: u32,
    pub per_page: u32,
    pub total: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Cases<'a>(pub(crate) &'a Kibana);

impl<'a> Cases<'a> {
    /// One page of cases visible to the user, across owners unless filtered.
    pub fn find(&self) -> FindCases<'a> {
        FindCases(
            self.0
                .request(Method::GET, Scope::Space, &["api", "cases", "_find"]),
        )
    }

    pub fn get(&self, id: &str) -> GetCase<'a> {
        GetCase(
            self.0
                .request(Method::GET, Scope::Space, &["api", "cases", id]),
        )
    }

    /// Creates a case from a [`NewCase`] or equivalent JSON.
    pub fn create<B: Serialize + ?Sized>(&self, case: &B) -> CreateCase<'a> {
        CreateCase(
            self.0
                .request(Method::POST, Scope::Space, &["api", "cases"])
                .json(case),
        )
    }

    /// Applies several versioned patches in one request.
    /// Kibana can return HTTP 406 when nothing would change.
    pub fn update(&self, patches: impl IntoIterator<Item = CasePatch>) -> UpdateCases<'a> {
        let cases: Vec<CasePatch> = patches.into_iter().collect();
        UpdateCases(
            self.0
                .request(Method::PATCH, Scope::Space, &["api", "cases"])
                .field("cases", cases),
        )
    }

    /// Deletes cases and their comments.
    pub fn delete<I: IntoIterator<Item = S>, S: AsRef<str>>(&self, ids: I) -> DeleteCases<'a> {
        let ids: Vec<String> = ids.into_iter().map(|id| id.as_ref().to_owned()).collect();
        DeleteCases(
            self.0
                .request(Method::DELETE, Scope::Space, &["api", "cases"])
                .param("ids", Value::from(ids)),
        )
    }

    /// Adds a [`CaseComment`], an [`AlertAttachment`] or other attachment JSON
    /// and returns the updated case. Adding one changes the case version.
    /// Attaching the same alert twice can succeed without adding a second copy.
    pub fn add_comment<B: Serialize + ?Sized>(&self, case_id: &str, comment: &B) -> AddComment<'a> {
        AddComment(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "cases", case_id, "comments"],
                )
                .json(comment),
        )
    }

    /// Replaces the text of a comment, whose owner cannot change, and returns the
    /// updated case.
    ///
    /// `version` is the comment's own, from [`Self::find_comments`], not the
    /// case's. A comment changed since then fails with HTTP 409.
    ///
    /// Alert attachments are left out on purpose. Kibana would replace their
    /// alerts without updating the alerts themselves. Delete the attachment and
    /// add another instead. Keep the ID and index of each alert, and the rule, in
    /// case the second step fails.
    ///
    /// In a closed case Kibana deletes the attachment and then refuses to add
    /// alerts with HTTP 400, so reopen the case first. If the case synchronizes
    /// its alerts, that also reopens them, and from 9.2 on clears their close
    /// reasons. To prevent this, turn `settings.syncAlerts` off in an update of
    /// its own before the one that reopens the case, and on again only after the
    /// case is closed.
    ///
    /// ```compile_fail,E0308
    /// use crabana::cases::{AlertAttachment, SECURITY_OWNER};
    ///
    /// # fn run(cases: crabana::cases::Cases<'_>) {
    /// let alerts = AlertAttachment::new(SECURITY_OWNER, [("alert-id", "index")]);
    /// // An `AlertAttachment` is not a `CaseComment`.
    /// cases.update_comment("case-id", "comment-id", "version", &alerts);
    /// # }
    /// ```
    ///
    /// Changing a comment takes its text and version from the same read:
    ///
    /// ```no_run
    /// use crabana::cases::{CaseComment, SECURITY_OWNER};
    ///
    /// # async fn run(client: &crabana::Kibana) -> crabana::Result<()> {
    /// let cases = client.cases();
    /// let page = cases.find_comments("case-id").send_json().await?;
    /// let text = CaseComment::user(SECURITY_OWNER, "Confirmed as a false positive.");
    /// for comment in &page.comments {
    ///     let (Some(id), Some(version)) = (comment["id"].as_str(), comment["version"].as_str())
    ///     else {
    ///         continue;
    ///     };
    ///     if comment["comment"] == "Probably a false positive." {
    ///         cases.update_comment("case-id", id, version, &text).send().await?;
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn update_comment(
        &self,
        case_id: &str,
        comment_id: &str,
        version: &str,
        comment: &CaseComment,
    ) -> UpdateComment<'a> {
        UpdateComment(
            self.0
                .request(
                    Method::PATCH,
                    Scope::Space,
                    &["api", "cases", case_id, "comments"],
                )
                .json(comment)
                .nonempty("id", comment_id)
                .nonempty("version", version)
                .field("id", comment_id)
                .field("version", version),
        )
    }

    /// Deletes one comment or attachment from the case.
    ///
    /// The ID of an attachment is in the `comments` of the case that
    /// [`Self::add_comment`] or [`Self::attach_file`] returned, under
    /// [`Case::extra`]. Keep it: on Kibana 9.0 and later, [`Self::get`] leaves
    /// `comments` out, and [`Self::find_comments`] lists only text comments.
    ///
    /// Deleting an alert attachment also removes the case from the alert's
    /// `kibana.alert.case_ids`, although Kibana only logs a failure to do so.
    /// Deleting a file attachment only detaches the file, whose contents Kibana
    /// keeps until the case is deleted.
    pub fn delete_comment(&self, case_id: &str, comment_id: &str) -> DeleteComment<'a> {
        DeleteComment(self.0.request(
            Method::DELETE,
            Scope::Space,
            &["api", "cases", case_id, "comments", comment_id],
        ))
    }

    /// Attaches a file and returns the updated case.
    ///
    /// Kibana takes the file's type from the extension of `file_name`, and lists
    /// the file without it. It answers HTTP 400 for a name without an extension,
    /// for one longer than 160 characters before the extension, and for types
    /// other than common images except GIF, plain text, CSV, JSON, PDF and the
    /// archives `.zip`, `.gz`, `.bz`, `.bz2`, `.7z` and `.tar`. Put others, such
    /// as `.eml` or `.pcap`, in one of these archives. By default Kibana accepts
    /// up to 100 MiB, or 10 MiB for an image.
    pub fn attach_file(
        &self,
        case_id: &str,
        file_name: &str,
        contents: impl Into<Vec<u8>>,
    ) -> AttachFile<'a> {
        AttachFile(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "cases", case_id, "files"],
                )
                .file(file_name, "application/octet-stream", contents.into()),
        )
    }

    /// Sends the case to an external incident system through a connector, and
    /// returns the updated case. The first push through a connector creates an
    /// incident, and later ones update it. If the space's case settings say so,
    /// Kibana also closes the case, and with it the alerts it synchronizes.
    ///
    /// Kibana does not check that `connector_id` is the connector selected in the
    /// case, but takes the incident's fields, such as a Jira issue type, from the
    /// selected one. Select the connector in the case first.
    ///
    /// After any error, check the external system before trying again: the
    /// incident may exist although the push failed, and the next push then
    /// creates a second one. HTTP 424 means that the connector failed, possibly
    /// after it created the incident. It adds the comments in a second step,
    /// which fails if its account may not comment, for example. HTTP 409 means
    /// that the case changed during the push, so that Kibana did not record the
    /// incident in it.
    ///
    /// A push can also change the versions of the comments it sends. No connector
    /// for cases works with a Basic license.
    pub fn push(&self, case_id: &str, connector_id: &str) -> PushCase<'a> {
        PushCase(
            self.0
                .request(
                    Method::POST,
                    Scope::Space,
                    &["api", "cases", case_id, "connector", connector_id, "_push"],
                )
                .json(&json!({})),
        )
    }

    /// The cases an alert is attached to, given the alert's `_id`, without paging.
    /// Kibana leaves out cases the user may not read, and those beyond 10,000.
    /// Elastic marks this route as a technical preview.
    pub fn find_by_alert(&self, alert_id: &str) -> FindCasesByAlert<'a> {
        FindCasesByAlert(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "cases", "alerts", alert_id],
        ))
    }

    /// One page of the case's user comments. Alert attachments are not
    /// included; see [`Self::alerts`].
    pub fn find_comments(&self, case_id: &str) -> FindComments<'a> {
        FindComments(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "cases", case_id, "comments", "_find"],
        ))
    }

    /// Every alert attached to the case, without paging.
    pub fn alerts(&self, case_id: &str) -> CaseAlerts<'a> {
        CaseAlerts(self.0.request(
            Method::GET,
            Scope::Space,
            &["api", "cases", case_id, "alerts"],
        ))
    }
}

endpoint! {
    /// `GET /api/cases/{caseId}/alerts`
    CaseAlerts => Vec<CaseAlert>
}

endpoint! {
    /// `GET /api/cases/_find`
    FindCases => CasePage
}

impl FindCases<'_> {
    /// One-based page number.
    pub fn page(self, page: u32) -> Self {
        Self(self.0.positive_param("page", page))
    }

    pub fn per_page(self, per_page: u32) -> Self {
        Self(self.0.positive_param("perPage", per_page))
    }

    /// Restricts results to an owner such as [`SECURITY_OWNER`]. Repeat for several owners.
    pub fn owner(self, owner: &str) -> Self {
        Self(self.0.append_param("owner", owner))
    }

    pub fn search(self, text: &str) -> Self {
        Self(self.0.param("search", text))
    }

    pub fn status(self, status: CaseStatus) -> Self {
        Self(self.0.param("status", status.as_str()))
    }

    pub fn severity(self, severity: Severity) -> Self {
        Self(self.0.param("severity", severity.as_str()))
    }

    /// Restricts results to cases with this tag. Repeat for several tags.
    pub fn tag(self, tag: &str) -> Self {
        Self(self.0.append_param("tags", tag))
    }

    /// A case field such as `createdAt`, `updatedAt`, `title` or `severity`.
    pub fn sort_field(self, field: &str) -> Self {
        Self(self.0.param("sortField", field))
    }

    pub fn sort_order(self, order: SortOrder) -> Self {
        Self(self.0.param("sortOrder", order.as_str()))
    }
}

endpoint! {
    /// `GET /api/cases/{caseId}`
    GetCase => Case
}

endpoint! {
    /// `POST /api/cases`
    CreateCase => Case
}

endpoint! {
    /// `PATCH /api/cases`
    UpdateCases => Vec<Case>
}

endpoint! {
    /// `DELETE /api/cases`
    DeleteCases => Empty
}

endpoint! {
    /// `POST /api/cases/{caseId}/comments`
    AddComment => Case
}

endpoint! {
    /// `PATCH /api/cases/{caseId}/comments`
    UpdateComment => Case
}

endpoint! {
    /// `DELETE /api/cases/{caseId}/comments/{commentId}`
    DeleteComment => Empty
}

endpoint! {
    /// `POST /api/cases/{caseId}/files`
    AttachFile => Case
}

endpoint! {
    /// `POST /api/cases/{caseId}/connector/{connectorId}/_push`
    PushCase => Case
}

endpoint! {
    /// `GET /api/cases/alerts/{alertId}`
    FindCasesByAlert => Vec<RelatedCase>
}

impl FindCasesByAlert<'_> {
    /// Restricts results to an owner such as [`SECURITY_OWNER`]. Repeat for several owners.
    pub fn owner(self, owner: &str) -> Self {
        Self(self.0.append_param("owner", owner))
    }
}

endpoint! {
    /// `GET /api/cases/{caseId}/comments/_find`
    FindComments => CommentPage
}

impl FindComments<'_> {
    /// One-based page number.
    pub fn page(self, page: u32) -> Self {
        Self(self.0.positive_param("page", page))
    }

    pub fn per_page(self, per_page: u32) -> Self {
        Self(self.0.positive_param("perPage", per_page))
    }

    pub fn sort_order(self, order: SortOrder) -> Self {
        Self(self.0.param("sortOrder", order.as_str()))
    }
}

paginated!(FindCases => CasePage, FindComments => CommentPage);
